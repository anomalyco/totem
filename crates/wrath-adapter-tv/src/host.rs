//! The thin imperative shell around the pure television codec.
//!
//! Everything a value cannot express lives here, and nothing else does:
//!
//! - the `reqwest` client that performs the [`TvCall::Http`](crate::codec::TvCall::Http) requests
//!   the codec planned, against URLs the pure [`endpoint`](crate::endpoint) module validated;
//! - the `tokio-tungstenite` channels that carry the
//!   [`TvCall::WebSocket`](crate::codec::TvCall::WebSocket) frames, including the webOS register
//!   handshake and the Tizen token capture;
//! - the UDP socket that sends the [`magic_packet`](crate::wol::magic_packet);
//! - the vault handle that holds a webOS client key, a Tizen token and a Sony pre-shared key;
//! - the poll loop, the adapter's manifest, and mounting things and turning
//!   [`ThingDelta`]s into bus facts.
//!
//! No protocol parsing, no state reduction and no command encoding happens here: this module
//! decides *when* to do something, never *what* it means. Every reply is handed to a pure reader
//! ([`codec::updates_from_webos_response`] and its siblings) together with the opaque label the
//! planner attached to the call that produced it.
//!
//! # Egress and SSRF
//!
//! Every request URL is built by [`endpoint::http_url_with_query`] or
//! [`endpoint::ws_url_with_query`] from a validated local host and a fixed path, and is then
//! checked again against the adapter's own
//! [`EgressPolicy`](wrath_adapter_sdk::http::EgressPolicy) before a socket is opened. A
//! configuration that names a public host, a link-local metadata address or a userinfo-carrying
//! URL is refused at build time, so the shell never has to decide whether a target is safe. A
//! magic packet destination is checked by [`endpoint::validate_wol_destination`], which allows the
//! limited broadcast address and nothing beyond the local network.
//!
//! # Credentials
//!
//! A pairing credential never becomes a pure value, a bus fact or a log line. The pure planner
//! emits a Tizen query *without* a token and Bravia headers *without* the pre-shared key; this
//! module adds both from the vault at the moment the socket is opened, and writes a newly issued
//! webOS client key or Tizen token straight back into the vault.
//!
//! # An older answer never overwrites a newer one
//!
//! The poll loop runs in its own task while request handlers send commands, each exchange on its
//! own connection, so answers can arrive in any order: a poll round that asked before a command
//! can finish after the command was confirmed, and of two commands to one television the older
//! one can be answered last. Each describes the television before the newer change. Every poll
//! round and every command is stamped per television in the SDK's [`StateFence`] when it goes
//! out, and the updates of an answer the fence calls stale are not folded in. A superseded
//! command is still answered; only its updates are withheld, and the next poll reports the
//! television again.
//!
//! # One session at a time for a Vidaa television
//!
//! A Vidaa television's broker knows this adapter by one client identifier, and MQTT lets a
//! client identifier hold one session: a second sign-in drops the first. The poll loop, the
//! request handlers and pairing therefore never open a session themselves. Each television has
//! one lane, a task that owns its sessions and runs them one after another in the order they
//! were asked for; see `vidaa_lane`. A poll's session ends as soon as its reads are answered,
//! so a command waits milliseconds behind it, not the two seconds a silent television is given.
//! A command is answered once the television's broker confirms it has it (it answers a ping
//! sent after the command): what the television says next is listened for only while nothing
//! else is waiting. A session nobody waits for any more (its request ran out of time) or asked
//! of an adapter that has since stopped is never opened, so a television is not sent a command,
//! and no pairing is kept, after the request or the integration is gone.
//!
//! # Starting does not wait on every television
//!
//! The first poll round reads every television at once and is given [`STARTUP_POLL_WAIT`] in
//! all, so the adapter is ready in bounded time however many televisions there are and whether
//! they answer, are off, or are waiting to be paired. One that has not answered by then is read
//! again by the poll loop.
//!
//! # Only what answered is listed
//!
//! A configured television is not a device until it has answered: an address where nothing
//! answers lists nothing, and the integration reads as not working. The shell folds the
//! configuration in at start, but publishes a television's facts, and the integration's own
//! status, only once that television (or, for the status, any television) answered a request.
//! A Tizen remote channel is write-only, so a Tizen television is asked for its device
//! description at [`tizen::DEVICE_INFO_PATH`] instead.
//!
//! # Taint
//!
//! Application names, input labels and device names are written by whoever controls the
//! television. Every fact this shell emits therefore carries `Origin::ExternalUntrusted`, so vendor
//! text can never be laundered into trustworthy local state.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::stream::FuturesUnordered;
use futures_util::{SinkExt, Stream, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::Message;
use wrath_adapter_media::schema::MediaCommand;
use wrath_adapter_sdk::app::{
    AdapterApp, AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext,
};
use wrath_adapter_sdk::error::{SdkError, SdkResult};
use wrath_adapter_sdk::http::EgressPolicy;
use wrath_adapter_sdk::pure::{AlgebraError, PureReducer, SchemaTag, ThingDelta, ThingKey};
use wrath_adapter_sdk::wrath_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, Event, Origin, SafetyClass, Schema,
    SchemaName, SchemaPattern,
};
use wrath_adapter_sdk::{FenceStamp, StateFence};
use wrath_adapter_vault::{
    is_valid_secret_name, normalize_secret_name, SecretEntry, SecretKind, SecretValue, VaultStore,
};

use crate::bravia::{self, BraviaResponse};
use crate::codec::{self, TvCall, TvCodec, TvCodecState, TvRequest, TvUpdate, WireMethod};
use crate::dialect::TvDialect;
use crate::endpoint;
use crate::roku;
use crate::schema;
use crate::tizen::{self, TizenMessage};
use crate::vidaa;
use crate::webos::{self, WebosMessage};
use crate::wol::{self, MacAddress};

/// Default adapter name, also the last segment of its derived principal.
pub const DEFAULT_NAME: &str = "tv";
/// Default prefix this adapter owns on the bus.
pub const DEFAULT_OWNED_PREFIX: &str = "/tv";
/// Default per-request timeout for a local television.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Default interval between poll rounds.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(30);
/// Shortest poll interval accepted.
pub const MIN_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Largest HTTP response body read from a television, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Largest WebSocket frame accepted, in bytes.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
/// UDP port a magic packet is sent to by default (the discard service).
pub const DEFAULT_BROADCAST_PORT: u16 = 9;
/// Egress CIDRs a local television household typically lives on.
///
/// `192.168.0.0/16` is one of the three RFC 1918 private blocks and is never a real host address,
/// so a host that starts from this placeholder gets a manifest that validates and still cannot
/// reach the public internet. A deployment should narrow it to its own subnet.
pub const DEFAULT_DEVICE_CIDRS: &[&str] = &["192.168.0.0/16"];

/// Descriptor for `media_player@1` (retained, [`SafetyClass::Standard`]).
///
/// This is byte-for-byte the descriptor `wrath-adapter-media` registers, because the core refuses
/// a second registration of one schema name that disagrees with the first. `tests/` asserts the
/// two stay identical.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn media_player_schema() -> SdkResult<Schema> {
    Ok(Schema::new(
        media_player_schema_name()?,
        schema::media_player_json_schema(),
    )
    .with_retained(true)
    .with_safety(SafetyClass::Standard)
    .with_description("Normalized media player state and control"))
}

/// Descriptor for `tv@1` (retained, [`SafetyClass::Standard`]).
///
/// This is byte-for-byte the descriptor `wrath-adapter-homekit-controller` registers, for the same
/// reason: the core refuses a conflicting second registration.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn tv_schema() -> SdkResult<Schema> {
    Ok(Schema::new(tv_schema_name()?, schema::tv_json_schema())
        .with_retained(true)
        .with_safety(SafetyClass::Standard)
        .with_description("Normalized television power, input and remote-key state and control"))
}

/// Descriptor for `tv.request@1` (non-retained, [`SafetyClass::Standard`]).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn tv_request_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(tv_request_schema_name()?, schema::tv_request_json_schema())
            .with_retained(false)
            .with_safety(SafetyClass::Standard)
            .with_description(
                "One request to one television: power, input, application, remote key, volume or message",
            ),
    )
}

/// Descriptor for `tv.status@1` (retained, [`SafetyClass::Standard`]).
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn status_schema() -> SdkResult<Schema> {
    Ok(
        Schema::new(status_schema_name()?, schema::status_json_schema())
            .with_retained(true)
            .with_safety(SafetyClass::Standard)
            .with_description(
                "The television adapter's own televisions, pairings, inputs and polls",
            ),
    )
}

/// Every schema this adapter registers, in a stable order.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects one of this crate's constant schema tags.
pub fn tv_schemas() -> SdkResult<Vec<Schema>> {
    Ok(vec![
        media_player_schema()?,
        tv_schema()?,
        tv_request_schema()?,
        status_schema()?,
    ])
}

/// Parsed schema name for `media_player@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn media_player_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::MEDIA_PLAYER_SCHEMA_TAG)
}

/// Parsed schema name for `tv@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn tv_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::TV_SCHEMA_TAG)
}

/// Parsed schema name for `tv.request@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn tv_request_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::TV_REQUEST_SCHEMA_TAG)
}

/// Parsed schema name for `tv.status@1`.
///
/// # Errors
///
/// [`SdkError::Core`] if the core ever rejects this crate's own constant schema tag.
pub fn status_schema_name() -> SdkResult<SchemaName> {
    schema_name(schema::STATUS_SCHEMA_TAG)
}

/// One television the adapter talks to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvEndpoint {
    /// The television identifier, which is also its thing key segment.
    pub id: String,
    /// Which protocol family it speaks.
    pub dialect: TvDialect,
    /// The television's host, validated as local by [`TvConfig::validate`].
    pub host: String,
    /// The port its dialect is reached on.
    pub port: u16,
    /// Whether the WebSocket channel is TLS-protected.
    pub secure: bool,
    /// The hardware address a magic packet is sent to, when one is known.
    pub mac: Option<MacAddress>,
    /// The name the household gave the television.
    pub friendly_name: Option<String>,
    /// An opaque `secret://` vault handle naming this television's pairing credential.
    pub secret_handle: Option<String>,
    /// An opaque `secret://` vault handle holding the TLS bundle a secure Vidaa television needs.
    pub tls_secret_handle: Option<String>,
}

impl TvEndpoint {
    /// Creates an endpoint on the dialect's default port.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the host is refused by the pure validator.
    pub fn new(
        id: impl Into<String>,
        dialect: TvDialect,
        host: impl Into<String>,
    ) -> SdkResult<Self> {
        let host = host.into();
        endpoint::validate_host(&host).map_err(|err| SdkError::Protocol(err.to_string()))?;
        Ok(Self {
            id: id.into(),
            dialect,
            host,
            port: dialect.default_port(),
            secure: false,
            mac: None,
            friendly_name: None,
            secret_handle: None,
            tls_secret_handle: None,
        })
    }

    /// Overrides the port.
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Uses the dialect's TLS port and a `wss://` channel.
    #[must_use]
    pub fn with_secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        if secure {
            if let Some(port) = self.dialect.secure_port() {
                self.port = port;
            }
        }
        self
    }

    /// Sets the hardware address a magic packet is sent to.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the address is not one safe MAC spelling.
    pub fn with_mac(mut self, mac: impl AsRef<str>) -> SdkResult<Self> {
        let parsed =
            wol::parse_mac(mac.as_ref()).map_err(|err| SdkError::Protocol(err.to_string()))?;
        self.mac = Some(parsed);
        Ok(self)
    }

    /// Sets the name the household gave the television.
    #[must_use]
    pub fn with_friendly_name(mut self, name: impl Into<String>) -> Self {
        self.friendly_name = Some(name.into());
        self
    }

    /// Names the opaque vault handle holding this television's pairing credential.
    #[must_use]
    pub fn with_secret_handle(mut self, handle: impl Into<String>) -> Self {
        self.secret_handle = Some(handle.into());
        self
    }

    /// Names the opaque vault handle holding the TLS bundle for a secure Vidaa television.
    #[must_use]
    pub fn with_tls_secret_handle(mut self, handle: impl Into<String>) -> Self {
        self.tls_secret_handle = Some(handle.into());
        self
    }

    /// The validated `http://` URL of one path on this television.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the host, port, path or query is refused.
    pub fn http_url(&self, path: &str) -> SdkResult<String> {
        let (path_only, query) = split_query(path);
        endpoint::http_url_with_query(&self.host, self.port, path_only, query)
            .map_err(|err| SdkError::Protocol(err.to_string()))
    }

    /// The validated `ws://` or `wss://` URL of one channel on this television.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the host, port, path or query is refused.
    pub fn ws_url(&self, path: &str, query: &str) -> SdkResult<String> {
        endpoint::ws_url_with_query(&self.host, self.port, self.secure, path, query)
            .map_err(|err| SdkError::Protocol(err.to_string()))
    }
}

/// The usual deployment, expressed as one value.
///
/// Every field is host policy: the adapter's name, the prefix it owns, the televisions it may
/// reach, how often it polls, which subnets it may egress to and where a magic packet is sent.
/// The codec sees none of it.
#[derive(Clone)]
pub struct TvConfig {
    /// Adapter name, also the last segment of its derived principal.
    pub name: String,
    /// Prefix the adapter owns on the bus.
    pub owned_prefix: String,
    /// The televisions this instance talks to.
    pub tvs: Vec<TvEndpoint>,
    /// Interval between poll rounds.
    pub poll_interval: Duration,
    /// Per-request timeout.
    pub request_timeout: Duration,
    /// Egress CIDRs declared in the manifest and enforced on every request.
    pub egress_cidrs: Vec<String>,
    /// Where a Wake-on-LAN magic packet is sent.
    pub broadcast_host: String,
    /// Which UDP port a magic packet is sent to.
    pub broadcast_port: u16,
    /// The vault that holds pairing credentials, when the deployment runs one.
    pub vault: Option<Arc<VaultStore>>,
}

impl TvConfig {
    /// Creates a configuration for a set of televisions with defaults.
    ///
    /// Defaults: name [`DEFAULT_NAME`], owned prefix [`DEFAULT_OWNED_PREFIX`], a 30 second poll
    /// interval, a five second request timeout, the limited broadcast address on port
    /// [`DEFAULT_BROADCAST_PORT`] and [`DEFAULT_DEVICE_CIDRS`].
    ///
    /// # Errors
    ///
    /// Whatever [`TvConfig::validate`] reports.
    pub fn new<I: IntoIterator<Item = TvEndpoint>>(tvs: I) -> SdkResult<Self> {
        let config = Self {
            name: DEFAULT_NAME.to_owned(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_owned(),
            tvs: tvs.into_iter().collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            egress_cidrs: DEFAULT_DEVICE_CIDRS
                .iter()
                .map(|cidr| (*cidr).to_owned())
                .collect(),
            broadcast_host: endpoint::LIMITED_BROADCAST_HOST.to_owned(),
            broadcast_port: DEFAULT_BROADCAST_PORT,
            vault: None,
        };
        config.validate()?;
        Ok(config)
    }

    /// [`TvConfig::new`] for a deployment that keeps pairing credentials in `vault`: a television
    /// with a saved key (a Sony pre-shared key, a paired LG or Samsung) can only be configured
    /// with the vault that keeps it.
    ///
    /// # Errors
    ///
    /// Whatever [`TvConfig::validate`] reports.
    pub fn with_vault_for<I: IntoIterator<Item = TvEndpoint>>(tvs: I, vault: Arc<VaultStore>) -> SdkResult<Self> {
        let config = Self {
            name: DEFAULT_NAME.to_owned(),
            owned_prefix: DEFAULT_OWNED_PREFIX.to_owned(),
            tvs: tvs.into_iter().collect(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            egress_cidrs: DEFAULT_DEVICE_CIDRS.iter().map(|cidr| (*cidr).to_owned()).collect(),
            broadcast_host: endpoint::LIMITED_BROADCAST_HOST.to_owned(),
            broadcast_port: DEFAULT_BROADCAST_PORT,
            vault: Some(vault),
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the adapter name and, with it, the derived principal.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the prefix the adapter owns on the bus.
    #[must_use]
    pub fn with_owned_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.owned_prefix = prefix.into();
        self
    }

    /// Adds one television.
    #[must_use]
    pub fn with_tv(mut self, tv: TvEndpoint) -> Self {
        self.tvs.push(tv);
        self
    }

    /// Sets the poll interval, clamped to at least [`MIN_POLL_INTERVAL`].
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(MIN_POLL_INTERVAL);
        self
    }

    /// Sets the per-request timeout.
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Replaces the egress CIDRs declared in the manifest.
    #[must_use]
    pub fn with_egress_cidrs<I, S>(mut self, cidrs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.egress_cidrs = cidrs.into_iter().map(Into::into).collect();
        self
    }

    /// Declares where a magic packet is sent.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when the destination is not the limited broadcast address or a
    /// local-network host, or when the port cannot be dialled.
    pub fn with_broadcast(mut self, host: impl Into<String>, port: u16) -> SdkResult<Self> {
        let host = host.into();
        endpoint::validate_wol_destination(&host)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
        endpoint::validate_port(port).map_err(|err| SdkError::Protocol(err.to_string()))?;
        self.broadcast_host = host;
        self.broadcast_port = port;
        Ok(self)
    }

    /// Supplies the vault that holds pairing credentials.
    #[must_use]
    pub fn with_vault(mut self, vault: Arc<VaultStore>) -> Self {
        self.vault = Some(vault);
        self
    }

    /// Re-checks every rule [`TvConfig::new`] enforces.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when there is no television, when an identifier, host or port is
    /// refused by the pure validator, when a secret handle is not an opaque vault reference or
    /// names a television this deployment has no vault for, when the magic-packet destination is
    /// not local, or when the adapter name or owned prefix is not a usable path.
    pub fn validate(&self) -> SdkResult<()> {
        if self.name.trim().is_empty() {
            return Err(SdkError::Protocol(
                "adapter name must not be empty".to_owned(),
            ));
        }
        if !self.owned_prefix.starts_with('/') {
            return Err(SdkError::Protocol(
                "owned_prefix must start with '/'".to_owned(),
            ));
        }
        if self.tvs.is_empty() {
            return Err(SdkError::Protocol(
                "at least one television must be configured".to_owned(),
            ));
        }
        for tv in &self.tvs {
            codec::validate_tv_id(&tv.id).map_err(|err| SdkError::Protocol(err.to_string()))?;
            endpoint::validate_host(&tv.host).map_err(|err| SdkError::Protocol(err.to_string()))?;
            endpoint::validate_port(tv.port).map_err(|err| SdkError::Protocol(err.to_string()))?;
            if let Some(handle) = tv.secret_handle.as_deref() {
                if !handle.starts_with("secret://") {
                    return Err(SdkError::Protocol(
                        "secret_handle must be an opaque secret:// vault reference; raw credentials are forbidden"
                            .to_owned(),
                    ));
                }
                let name = normalize_secret_name(handle)
                    .map_err(|err| SdkError::Protocol(err.to_string()))?;
                if !is_valid_secret_name(name) {
                    return Err(SdkError::Protocol(
                        "secret_handle is not a valid vault secret name".to_owned(),
                    ));
                }
                if self.vault.is_none() {
                    return Err(SdkError::Protocol(
                        "a television names a secret handle but no vault was supplied".to_owned(),
                    ));
                }
            }
            if tv.dialect == TvDialect::Vidaa && tv.secure && tv.tls_secret_handle.is_none() {
                return Err(SdkError::Protocol(
                    "a secure vidaa television needs a tls_secret_handle holding its certificate"
                        .to_owned(),
                ));
            }
            if let Some(handle) = tv.tls_secret_handle.as_deref() {
                if tv.dialect != TvDialect::Vidaa || !tv.secure {
                    return Err(SdkError::Protocol(
                        "tls_secret_handle is only used by a secure vidaa television".to_owned(),
                    ));
                }
                if !handle.starts_with("secret://") {
                    return Err(SdkError::Protocol(
                        "tls_secret_handle must be an opaque secret:// vault reference; raw keys are forbidden"
                            .to_owned(),
                    ));
                }
                let name = normalize_secret_name(handle)
                    .map_err(|err| SdkError::Protocol(err.to_string()))?;
                if !is_valid_secret_name(name) {
                    return Err(SdkError::Protocol(
                        "tls_secret_handle is not a valid vault secret name".to_owned(),
                    ));
                }
                if self.vault.is_none() {
                    return Err(SdkError::Protocol(
                        "a television names a TLS bundle but no vault was supplied".to_owned(),
                    ));
                }
            }
        }
        endpoint::validate_wol_destination(&self.broadcast_host)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
        endpoint::validate_port(self.broadcast_port)
            .map_err(|err| SdkError::Protocol(err.to_string()))?;
        if self.egress_cidrs.is_empty() {
            return Err(SdkError::Protocol(
                "egress_cidrs must not be empty for a network adapter".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Everything the shell needs at run time.
struct Shell {
    codec: TvCodec,
    state: Mutex<TvCodecState>,
    endpoints: BTreeMap<String, TvEndpoint>,
    client: reqwest::Client,
    policy: EgressPolicy,
    vault: Option<Arc<VaultStore>>,
    owned_prefix: String,
    accepted: Vec<SchemaName>,
    poll_interval: Duration,
    request_timeout: Duration,
    broadcast_host: String,
    broadcast_port: u16,
    /// Orders poll rounds and commands per television so an older answer is never folded in over
    /// a newer one; see the module documentation.
    fence: Mutex<StateFence>,
    /// Which televisions have answered, and which of those are listed; see the module
    /// documentation.
    listing: Mutex<Listing>,
    /// One lane for each Vidaa television, started at its first session; see [`vidaa_lane`].
    vidaa_lanes: BTreeMap<String, OnceLock<mpsc::Sender<VidaaJob>>>,
}

/// Which televisions have answered, and which are listed.
#[derive(Debug, Default)]
struct Listing {
    /// Televisions that answered at least one request.
    heard: BTreeSet<String>,
    /// Televisions whose facts are published: those heard, from the next fold on.
    listed: BTreeSet<String>,
}

impl Listing {
    /// Whether a delta for `key` may be published: a television once listed, and the status once
    /// any television is.
    fn lists(&self, key: &ThingKey) -> bool {
        if key.as_str() == codec::STATUS_KEY {
            return !self.listed.is_empty();
        }
        codec::tv_id_of(key).is_none_or(|id| self.listed.contains(id))
    }
}

impl Shell {
    /// Locks the pure state.
    fn lock_state(&self) -> std::sync::MutexGuard<'_, TvCodecState> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Locks the fence.
    fn lock_fence(&self) -> std::sync::MutexGuard<'_, StateFence> {
        self.fence.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// Records that a television answered.
    fn hear(&self, id: &str) {
        let mut listing = self.listing.lock().unwrap_or_else(|err| err.into_inner());
        listing.heard.insert(id.to_owned());
    }

    /// The endpoint of one television.
    fn endpoint(&self, id: &str) -> SdkResult<&TvEndpoint> {
        self.endpoints
            .get(id)
            .ok_or_else(|| SdkError::Protocol(format!("unknown television '{id}'")))
    }
}

/// A runnable television adapter.
///
/// It is a [`Adapter`] over the SDK's [`AdapterApp`]: the manifest, schema registration, thing
/// mounting and request dispatch come from the SDK, and the I/O this crate owns is wired in
/// through `on_init` and `on_run` hooks.
pub struct TvAdapter {
    app: AdapterApp<Arc<Shell>>,
    config: TvConfig,
}

impl TvAdapter {
    /// The configuration this adapter was built from.
    #[must_use]
    pub fn config(&self) -> &TvConfig {
        &self.config
    }

    /// Waits until schemas are registered, things are mounted and startup finished.
    ///
    /// # Errors
    ///
    /// [`SdkError::Protocol`] when startup failed, [`SdkError::Disconnected`] when the adapter
    /// stopped first.
    pub async fn wait_ready(&self) -> SdkResult<()> {
        self.app.wait_ready().await
    }
}

#[async_trait]
impl Adapter for TvAdapter {
    fn manifest(&self) -> &AdapterManifest {
        self.app.manifest()
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        self.app.run(ctx, shutdown).await
    }
}

/// Builds the adapter from a configuration.
///
/// # Errors
///
/// [`SdkError::Protocol`] for a configuration [`TvConfig::validate`] refuses, and any
/// [`SdkError`] from building the SDK app (an unusable name, prefix or schema).
pub fn build_tv_adapter(config: TvConfig) -> SdkResult<TvAdapter> {
    config.validate()?;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(config.request_timeout)
        .timeout(config.request_timeout)
        .build()
        .map_err(|err| SdkError::HttpTransport(err.to_string()))?;

    let accepted = vec![media_player_schema_name()?, tv_request_schema_name()?];

    let endpoints: BTreeMap<String, TvEndpoint> = config
        .tvs
        .iter()
        .map(|tv| (tv.id.clone(), tv.clone()))
        .collect();

    let vidaa_lanes = endpoints
        .values()
        .filter(|tv| tv.dialect == TvDialect::Vidaa)
        .map(|tv| (tv.id.clone(), OnceLock::new()))
        .collect();

    let shell = Arc::new(Shell {
        codec: TvCodec::new(),
        state: Mutex::new(TvCodecState::default()),
        endpoints,
        client,
        policy: EgressPolicy::local_only(config.egress_cidrs.clone()),
        vault: config.vault.clone(),
        owned_prefix: config.owned_prefix.clone(),
        accepted: accepted.clone(),
        poll_interval: config.poll_interval,
        request_timeout: config.request_timeout,
        broadcast_host: config.broadcast_host.clone(),
        broadcast_port: config.broadcast_port,
        fence: Mutex::new(StateFence::new()),
        listing: Mutex::new(Listing::default()),
        vidaa_lanes,
    });

    let mut builder: AdapterAppBuilder<Arc<Shell>> =
        AdapterApp::builder(config.name.clone(), config.owned_prefix.clone())?
            .version(env!("CARGO_PKG_VERSION"))
            .egress_local_only(config.egress_cidrs.clone())
            .with_state(Arc::clone(&shell));

    for descriptor in tv_schemas()? {
        builder = builder.register_schema(descriptor);
    }
    for name in [
        media_player_schema_name()?,
        tv_schema_name()?,
        status_schema_name()?,
    ] {
        builder = builder.emit_schema(name);
    }
    for name in accepted.clone() {
        builder = builder.accept_schema(name);
    }

    // Televisions and the adapter's own status are mounted when they are first published, which
    // is once a television answered; see the module documentation.
    for tv in &config.tvs {
        codec::tv_key(&tv.id).map_err(algebra)?;
    }

    let tv_glob = format!("{}/tvs/*", config.owned_prefix);
    builder = builder
        .on_request_json(
            tv_glob.clone(),
            SchemaPattern::Exact(media_player_schema_name()?),
            handle_media_request,
        )?
        .on_request_json(
            tv_glob,
            SchemaPattern::Exact(tv_request_schema_name()?),
            handle_tv_request,
        )?;

    let init_shell = Arc::clone(&shell);
    builder = builder.on_init(move |runtime: AdapterRuntime<Arc<Shell>>| {
        let shell = Arc::clone(&init_shell);
        async move {
            mount_entered(&shell, &runtime);
            let configured: Vec<TvUpdate> = shell.endpoints.values().map(configured).collect();
            fold_and_publish(&shell, &runtime, configured).await?;
            let _ = poll_round(&shell, &runtime, Some(STARTUP_POLL_WAIT)).await;
            Ok(())
        }
    });

    let poll_shell = Arc::clone(&shell);
    builder = builder.on_run(move |runtime: AdapterRuntime<Arc<Shell>>| {
        let shell = Arc::clone(&poll_shell);
        async move { run_poll_loop(shell, runtime).await }
    });

    Ok(TvAdapter {
        app: builder.build()?,
        config,
    })
}

/// The update that says how a television is configured.
/// Mounts every television the person entered, under the name they gave it, before any has
/// answered: it can be renamed, put in a room and used in a routine while it is off. Nothing is
/// said about its state until it answers (see [`Listing`]), so it reads as having no data, never
/// as off or idle.
fn mount_entered(shell: &Arc<Shell>, runtime: &AdapterRuntime<Arc<Shell>>) {
    // What its configuration alone would mount, worked out on a copy: the state is untouched.
    let scratch = shell.lock_state().clone();
    for tv in shell.endpoints.values() {
        let (_, produced) = shell.codec.step(&scratch, configured(tv));
        for delta in produced {
            let ThingDelta::Upsert { key, schemas, .. } = delta else {
                continue;
            };
            if key.as_str() == codec::STATUS_KEY {
                continue;
            }
            // A mount refused here is tried again when the television first answers.
            let _ = ensure_mounted(shell, runtime, &key, &schemas);
        }
    }
}

fn configured(tv: &TvEndpoint) -> TvUpdate {
    TvUpdate::Configured {
        id: tv.id.clone(),
        dialect: tv.dialect,
        name: tv.friendly_name.clone(),
        mac: tv.mac,
        secure: tv.secure,
    }
}

/// Handles a `media_player@1` request.
async fn handle_media_request(req: RequestContext<Arc<Shell>>) -> SdkResult<HandlerResponse> {
    let shell = Arc::clone(req.state());
    let runtime = req.runtime.clone();
    let key = relative_key(req.path().as_str(), &shell.owned_prefix)?;
    let command: MediaCommand = serde_json::from_value(req.payload().clone()).map_err(|_| {
        SdkError::handler("invalid_command", "payload is not a media_player@1 command")
    })?;

    let calls = {
        let state = shell.lock_state();
        codec::plan_media_command(&state, &key, &command).map_err(algebra)?
    };
    let id = codec::tv_id_of(&key)
        .ok_or_else(|| SdkError::handler("unknown_thing", "request path is not a television"))?
        .to_owned();

    let stamp = shell.lock_fence().command_started(&id);
    let updates = settle(
        &shell,
        &id,
        stamp,
        perform_all(&shell, &runtime, &id, &calls).await,
    )?;
    if let Some(updates) = updates.filter(|updates| !updates.is_empty()) {
        fold_and_publish(&shell, &runtime, updates).await?;
    }
    Ok(HandlerResponse::json(json!({
        "ok": true,
        "tv": id,
        "calls": calls.len(),
    })))
}

/// Handles a `tv.request@1` request.
async fn handle_tv_request(req: RequestContext<Arc<Shell>>) -> SdkResult<HandlerResponse> {
    let shell = Arc::clone(req.state());
    let runtime = req.runtime.clone();
    let key = relative_key(req.path().as_str(), &shell.owned_prefix)?;
    let request: TvRequest = serde_json::from_value(req.payload().clone()).map_err(|_| {
        SdkError::handler("invalid_command", "payload is not a tv.request@1 command")
    })?;

    let intent = request.validated().map_err(algebra)?;
    let calls = {
        let state = shell.lock_state();
        codec::plan_tv_request(&state, &key, &request).map_err(algebra)?
    };
    let id = codec::tv_id_of(&key)
        .ok_or_else(|| SdkError::handler("unknown_thing", "request path is not a television"))?
        .to_owned();

    let stamp = shell.lock_fence().command_started(&id);
    let updates = settle(
        &shell,
        &id,
        stamp,
        perform_all(&shell, &runtime, &id, &calls).await,
    )?;

    // The thing reflects what was asked for before the next poll confirms it. This is an
    // acknowledgement of the request, not a claim about the television's state; see
    // `codec::optimistic_updates`. A command a newer one superseded acknowledges nothing.
    if let Some(mut updates) = updates {
        {
            let state = shell.lock_state();
            if let Some(tv) = state.tvs.get(&id) {
                updates.extend(codec::optimistic_updates(&id, tv, &intent));
            }
        }
        if !updates.is_empty() {
            fold_and_publish(&shell, &runtime, updates).await?;
        }
    }

    Ok(HandlerResponse::json(json!({
        "ok": true,
        "tv": id,
        "calls": calls.len(),
    })))
}

/// Settles a command in the fence and says what of its answer may be folded in.
///
/// `Ok(None)` when a newer command to the same television went out meanwhile: its answer, not
/// this one, describes the television now, so this one is answered but changes nothing.
fn settle(
    shell: &Shell,
    id: &str,
    stamp: FenceStamp,
    outcome: SdkResult<Vec<TvUpdate>>,
) -> SdkResult<Option<Vec<TvUpdate>>> {
    let current = shell.lock_fence().command_settled(id, stamp);
    let updates = outcome?;
    if current {
        Ok(Some(updates))
    } else {
        Ok(None)
    }
}

/// Performs a planned call list and returns the updates the replies mean.
///
/// Consecutive frames that share one channel are sent over a single connection, so a poll round
/// pays for one webOS register handshake rather than one per query. Nothing here decides what a
/// reply *means*: each reply is handed to a pure reader together with the opaque label the planner
/// attached to the call that produced it.
async fn perform_all(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
    calls: &[TvCall],
) -> SdkResult<Vec<TvUpdate>> {
    let mut updates: Vec<TvUpdate> = Vec::new();
    let mut index = 0usize;

    while index < calls.len() {
        match &calls[index] {
            TvCall::WebSocket { path, query, .. } => {
                let mut frames: Vec<(String, bool, String)> = Vec::new();
                let mut end = index;
                while let Some(TvCall::WebSocket {
                    path: other_path,
                    query: other_query,
                    frame,
                    expect_reply,
                    label,
                }) = calls.get(end)
                {
                    if other_path != path || other_query != query {
                        break;
                    }
                    frames.push((frame.clone(), *expect_reply, label.clone()));
                    end += 1;
                }
                let dialect = shell.endpoint(id)?.dialect;
                match dialect {
                    TvDialect::Webos => {
                        for (label, message) in run_webos(shell, runtime, id, path, &frames).await?
                        {
                            if let WebosMessage::Response { payload, .. } = message {
                                updates.extend(codec::updates_from_webos_response(
                                    id, &label, &payload,
                                ));
                            }
                        }
                    }
                    TvDialect::Tizen => {
                        let plain: Vec<String> =
                            frames.iter().map(|(frame, _, _)| frame.clone()).collect();
                        run_tizen(shell, runtime, id, path, query, &plain).await?;
                    }
                    other => {
                        return Err(SdkError::Protocol(format!(
                            "the {other} dialect does not speak a websocket channel"
                        )))
                    }
                }
                index = end;
            }
            TvCall::Http {
                method,
                path,
                body,
                headers,
                label,
            } => {
                let dialect = shell.endpoint(id)?.dialect;
                let (status, bytes) =
                    perform_http(shell, runtime, id, *method, path, body.as_deref(), headers)
                        .await?;
                updates.extend(read_http_reply(dialect, id, label, status, &bytes)?);
                index += 1;
            }
            TvCall::Mqtt { .. } => {
                let mut publishes: Vec<(String, String)> = Vec::new();
                let mut end = index;
                while let Some(TvCall::Mqtt { topic, payload }) = calls.get(end) {
                    publishes.push((topic.clone(), payload.clone()));
                    end += 1;
                }
                updates.extend(run_vidaa(shell, runtime, id, &publishes).await?);
                index = end;
            }
            TvCall::WakeOnLan { mac } => {
                send_magic_packet(shell, mac).await?;
                updates.push(TvUpdate::WakeSent { id: id.to_owned() });
                index += 1;
            }
        }
    }

    Ok(updates)
}

/// One inbound MQTT packet, owned so the read buffer can be reused.
enum VidaaRead {
    /// A CONNACK return code.
    ConnAck(u8),
    /// One published document.
    Publish { topic: String, payload: Vec<u8> },
    /// The answer to a PINGREQ: the broker has read everything sent before it.
    PingResp,
    /// A packet this shell does not act on.
    Other,
}

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

type VidaaStream = Box<dyn AsyncReadWrite>;

/// How long a session keeps listening after the television accepted a pairing code, for the
/// tokens current firmware publishes next.
const VIDAA_TOKEN_WAIT: Duration = Duration::from_secs(2);
/// How long a command's session listens, after the command is answered, for the state
/// broadcast that usually follows it; see [`vidaa_overhear`].
const VIDAA_COMMAND_WAIT: Duration = Duration::from_millis(600);

/// What one Vidaa session is for, which decides how long it listens and for what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VidaaSession {
    /// A poll: the session needs the television's answers.
    Poll,
    /// A command: the television only has to receive it.
    Command,
    /// A request to show the pairing code.
    ShowCode,
    /// The answer to the pairing code.
    AnswerCode,
}

impl VidaaSession {
    /// Reads the purpose of a session off the actions it publishes.
    fn of(publishes: &[(String, String)]) -> Self {
        let action = |topic: &str| topic.rsplit('/').next().unwrap_or("").to_owned();
        let actions: Vec<String> = publishes.iter().map(|(topic, _)| action(topic)).collect();
        if actions.iter().any(|action| action == "authenticationcode") {
            Self::AnswerCode
        } else if actions.iter().any(|action| action == "vidaa_app_connect") {
            Self::ShowCode
        } else if actions
            .iter()
            .all(|action| action.starts_with("get") || matches!(action.as_str(), "sourcelist" | "applist"))
        {
            Self::Poll
        } else {
            Self::Command
        }
    }
}

/// The JSON document a secure Vidaa television's TLS secret holds.
///
/// `server_cert_pem` is the television's own certificate, saved by its owner; the session is
/// pinned to it. The client certificate and key are the ones current firmware asks a remote
/// control for. They are the owner's to supply: this crate ships neither.
#[derive(serde::Deserialize)]
struct VidaaTlsBundle {
    server_cert_pem: String,
    #[serde(default)]
    client_cert_pem: Option<String>,
    #[serde(default)]
    client_key_pem: Option<String>,
}

/// How many sessions may wait for one television before the next asker waits to join them.
const VIDAA_LANE_DEPTH: usize = 8;

/// One Vidaa session waiting its turn on a television's lane.
struct VidaaJob {
    shell: Arc<Shell>,
    runtime: AdapterRuntime<Arc<Shell>>,
    publishes: Vec<(String, String)>,
    answer: oneshot::Sender<SdkResult<Vec<TvUpdate>>>,
}

impl VidaaJob {
    /// Whether the session should still be opened: its asker is waiting for the answer, and the
    /// adapter it was asked of is running.
    ///
    /// A request handler is dropped when its request runs out of time, and every handler and
    /// the poll loop when the adapter stops. Either way the television must not be touched for
    /// it afterwards.
    fn wanted(&self) -> bool {
        !self.answer.is_closed() && !*self.runtime.shutdown().borrow()
    }
}

/// Resolves once the adapter a session was asked of has stopped.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    // An error means the adapter's own end of the signal is gone, which is stopped too.
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// Runs one Vidaa session for a television, after every session asked for before it.
///
/// Every session signs in with the television's one client identifier, and an MQTT broker lets
/// a client identifier hold one session: when a second signs in, the first is dropped. The poll
/// loop, the request handlers and pairing would cut each other off, so each television has one
/// lane, and a session is handed to it instead of being opened by whoever wants it.
async fn run_vidaa(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
    publishes: &[(String, String)],
) -> SdkResult<Vec<TvUpdate>> {
    let lane = shell.vidaa_lanes.get(id).ok_or_else(|| {
        SdkError::Protocol("an mqtt call was planned for a non-vidaa television".to_owned())
    })?;
    let lane = lane.get_or_init(|| {
        let (lane, jobs) = mpsc::channel(VIDAA_LANE_DEPTH);
        tokio::spawn(vidaa_lane(id.to_owned(), jobs));
        lane
    });
    let stopped = || SdkError::Disconnected("the television's sessions have stopped".to_owned());
    let (answer, answered) = oneshot::channel();
    lane.send(VidaaJob {
        shell: Arc::clone(shell),
        runtime: runtime.clone(),
        publishes: publishes.to_vec(),
        answer,
    })
    .await
    .map_err(|_| stopped())?;
    answered.await.map_err(|_| stopped())?
}

/// Owns one television's broker sessions: one at a time, in the order they were asked for.
///
/// The lane holds nothing between sessions, so it ends when the adapter that feeds it is gone.
/// It outlives one run of the adapter, so each session is checked against the run that asked
/// for it: one that is no longer [wanted](VidaaJob::wanted) when its turn comes is dropped
/// unopened, however many were waiting.
async fn vidaa_lane(id: String, mut jobs: mpsc::Receiver<VidaaJob>) {
    // The session asked for while a command's session was still listening.
    let mut waiting: Option<VidaaJob> = None;
    loop {
        let job = match waiting.take() {
            Some(job) => job,
            None => match jobs.recv().await {
                Some(job) => job,
                None => return,
            },
        };
        if job.wanted() {
            waiting = vidaa_session(job, &id, &mut jobs).await;
        }
    }
}

/// Performs one short-lived Vidaa MQTT session: connect, subscribe, publish, collect feedback.
///
/// A session is deliberately short. A television in standby keeps a TCP connection open without
/// answering, so a missed reply is the only reliable sign it is asleep; closing after each round
/// also means no socket stays open for every television in the house. The pairing the
/// television issued is the only thing that survives, in the vault.
///
/// The session ends at once, and keeps nothing, when the adapter that asked for it stops.
/// Returns the session asked for while a command's session was listening, for the lane to run
/// next.
async fn vidaa_session(
    job: VidaaJob,
    id: &str,
    jobs: &mut mpsc::Receiver<VidaaJob>,
) -> Option<VidaaJob> {
    let VidaaJob {
        shell,
        runtime,
        publishes,
        mut answer,
    } = job;
    let mut stop = runtime.shutdown();
    let session = VidaaSession::of(&publishes);

    let opened = tokio::select! {
        biased;
        () = stopped(&mut stop) => return None,
        opened = vidaa_subscribed(&shell, &runtime, id) => opened,
    };
    let (mut stream, client_id) = match opened {
        Ok(opened) => opened,
        Err(err) => {
            let _ = answer.send(Err(err));
            return None;
        }
    };
    // Signing in can take a television seconds. If the asker gave up meanwhile, nothing is said.
    if answer.is_closed() {
        let _ = stream.write_all(&vidaa::encode_disconnect()).await;
        return None;
    }
    for (topic, payload) in &publishes {
        // The planner addressed the television's stable client id; the broker knows this session
        // by the identity it signed in with, which wraps that id.
        let topic = topic.replacen(&vidaa::client_id(id), &client_id, 1);
        let packet = vidaa::encode_publish(&topic, payload.as_bytes());
        if let Err(err) = write_vidaa(&mut stream, packet).await {
            let _ = answer.send(Err(err));
            return None;
        }
    }

    if session == VidaaSession::Command {
        let mut buffer: Vec<u8> = Vec::new();
        let received = tokio::select! {
            biased;
            () = stopped(&mut stop) => return None,
            received = vidaa_received(&mut stream, id, shell.request_timeout, &mut buffer) => received,
        };
        // The television has the command, which is all its asker waits for.
        let said = match received {
            Ok(said) => said,
            Err(err) => {
                let _ = answer.send(Err(err));
                return None;
            }
        };
        let _ = answer.send(Ok(said));
        let (heard, next) = vidaa_overhear(&mut stream, id, jobs, &mut stop, &mut buffer).await;
        let _ = stream.write_all(&vidaa::encode_disconnect()).await;
        if !heard.is_empty() && !*stop.borrow() {
            let _ = fold_and_publish(&shell, &runtime, heard).await;
        }
        return next;
    }

    let outcome = tokio::select! {
        biased;
        () = stopped(&mut stop) => return None,
        // Nobody is left to tell what a poll read or whether a code is showing. The answer to
        // a code is still waited for: the television may accept it, and then it is paired.
        () = answer.closed(), if session != VidaaSession::AnswerCode => return None,
        outcome = vidaa_listen(&shell, &runtime, id, session, &mut stream) => outcome,
    };
    let _ = stream.write_all(&vidaa::encode_disconnect()).await;
    let _ = answer.send(outcome);
    None
}

/// Opens a session for one television, subscribed to what the television says, and returns it
/// with the client identity the broker accepted.
async fn vidaa_subscribed(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
) -> SdkResult<(VidaaStream, String)> {
    let endpoint = shell.endpoint(id)?;
    if endpoint.dialect != TvDialect::Vidaa {
        return Err(SdkError::Protocol(
            "an mqtt call was planned for a non-vidaa television".to_owned(),
        ));
    }
    shell
        .policy
        .check_host_only(&endpoint.host)
        .map_err(|err| SdkError::EgressDenied(err.to_string()))?;

    let (mut stream, client_id) = open_vidaa(shell, runtime, id).await?;
    shell.hear(id);
    let own_root = format!("{}/{client_id}/#", vidaa::FEEDBACK_ROOT);
    let broadcast = format!("{}/broadcast/#", vidaa::FEEDBACK_ROOT);
    let topics = [broadcast.as_str(), own_root.as_str()];
    write_vidaa(&mut stream, vidaa::encode_subscribe(1, &topics)).await?;
    Ok((stream, client_id))
}

/// Waits until the television's broker has a command: it answers a PINGREQ sent after the
/// command only once it has read everything before it.
///
/// Without this, a command could be written to a session the broker has already dropped, or be
/// lost when the next session signs in: a broker drops the older session of a client
/// identifier without reading what it had not read yet. Returns what the television said in the
/// meantime.
async fn vidaa_received(
    stream: &mut VidaaStream,
    id: &str,
    patience: Duration,
    buffer: &mut Vec<u8>,
) -> SdkResult<Vec<TvUpdate>> {
    stream
        .write_all(&vidaa::encode_pingreq())
        .await
        .map_err(io_error)?;
    let deadline = tokio::time::Instant::now() + patience;
    let mut said: Vec<TvUpdate> = Vec::new();
    loop {
        let packet = tokio::time::timeout_at(deadline, read_vidaa(stream, buffer))
            .await
            .map_err(|_| {
                SdkError::Timeout(
                    "the television did not confirm that it received the command".to_owned(),
                )
            })??;
        match packet {
            VidaaRead::PingResp => return Ok(said),
            VidaaRead::Publish { topic, payload } => {
                said.extend(codec::updates_from_vidaa_message(id, &topic, &payload));
            }
            _ => {}
        }
    }
}

/// Listens on a command's session for what the television says next: usually its new state,
/// within a few hundred milliseconds.
///
/// Nobody waits for this. It ends when the television has had [`VIDAA_COMMAND_WAIT`], and at
/// once when another session is asked for (returned for the lane to run next) or the adapter
/// stops, so commands sent one after another are not held up by each other's listening.
async fn vidaa_overhear(
    stream: &mut VidaaStream,
    id: &str,
    jobs: &mut mpsc::Receiver<VidaaJob>,
    stop: &mut watch::Receiver<bool>,
    buffer: &mut Vec<u8>,
) -> (Vec<TvUpdate>, Option<VidaaJob>) {
    let deadline = tokio::time::Instant::now() + VIDAA_COMMAND_WAIT;
    let mut heard: Vec<TvUpdate> = Vec::new();
    loop {
        tokio::select! {
            biased;
            () = stopped(stop) => return (Vec::new(), None),
            next = jobs.recv() => return (heard, next),
            packet = tokio::time::timeout_at(deadline, read_vidaa(stream, buffer)) => {
                match packet {
                    Ok(Ok(VidaaRead::Publish { topic, payload })) => {
                        heard.extend(codec::updates_from_vidaa_message(id, &topic, &payload));
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => return (heard, None),
                }
            }
        }
    }
}

/// Collects what a poll or a pairing session is answered with.
///
/// A poll needs its answers, and is done the moment it has them all. Pairing waits for the
/// television's own word.
async fn vidaa_listen(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
    session: VidaaSession,
    stream: &mut VidaaStream,
) -> SdkResult<Vec<TvUpdate>> {
    let mut unanswered: Vec<vidaa::MessageKind> = match session {
        VidaaSession::Poll => vidaa::SNAPSHOT_ANSWERS.to_vec(),
        _ => Vec::new(),
    };
    let patience = match session {
        VidaaSession::Poll => shell.request_timeout.min(Duration::from_secs(2)),
        _ => shell.request_timeout,
    };
    let mut deadline = tokio::time::Instant::now() + patience;
    let mut buffer: Vec<u8> = Vec::new();
    let mut updates: Vec<TvUpdate> = Vec::new();
    let mut heard = false;
    let mut code_shown = false;
    let mut already_paired = false;
    let mut answer: Option<vidaa::AuthResult> = None;
    let mut pairing: Option<vidaa::Pairing> = None;
    while let Ok(packet) = tokio::time::timeout_at(deadline, read_vidaa(stream, &mut buffer)).await
    {
        let VidaaRead::Publish { topic, payload } = packet? else {
            continue;
        };
        heard = true;
        updates.extend(codec::updates_from_vidaa_message(id, &topic, &payload));
        let kind = vidaa::message_kind(&topic);
        if session == VidaaSession::Poll {
            unanswered.retain(|awaited| *awaited != kind);
            if unanswered.is_empty() {
                break;
            }
        }
        match (session, kind) {
            (VidaaSession::ShowCode, vidaa::MessageKind::Authentication) => {
                code_shown = true;
                break;
            }
            (VidaaSession::ShowCode, vidaa::MessageKind::AppConnect) => {
                if vidaa::parse_app_connect(&payload) == Some(true) {
                    already_paired = true;
                    break;
                }
            }
            (VidaaSession::AnswerCode, vidaa::MessageKind::AuthCode) => {
                answer = vidaa::parse_auth_code(&payload);
                match answer {
                    Some(vidaa::AuthResult::Accepted) if pairing.is_none() => {
                        deadline = tokio::time::Instant::now() + VIDAA_TOKEN_WAIT;
                    }
                    Some(_) => break,
                    None => {}
                }
            }
            (VidaaSession::AnswerCode, vidaa::MessageKind::Tokens) => {
                pairing = vidaa::parse_tokens(&payload);
                if pairing.is_some() {
                    break;
                }
            }
            _ => {}
        }
    }

    match session {
        VidaaSession::Poll if !heard => Err(SdkError::Protocol(
            "the television's broker accepted the session but published nothing; it may be in standby or not paired yet".to_owned(),
        )),
        VidaaSession::ShowCode if !(code_shown || already_paired) => Err(SdkError::handler(
            "no_pairing_code",
            "the television did not show a pairing code; check that it is on and try again",
        )),
        VidaaSession::AnswerCode => match (answer, pairing) {
            (Some(vidaa::AuthResult::Rejected), _) => Err(SdkError::handler(
                "pairing_refused",
                "the television refused the code; ask it to show a new one and try again",
            )),
            (None, None) => Err(SdkError::handler(
                "pairing_unanswered",
                "the television did not answer the code; ask it to show a new one and try again",
            )),
            // Older firmware accepts the code and issues nothing: it remembers the client id.
            (_, issued) => {
                keep_vidaa_pairing(shell, runtime, id, &issued.unwrap_or_default())?;
                Ok(updates)
            }
        },
        _ => Ok(updates),
    }
}

/// Keeps what the television issued when it accepted the code.
///
/// A television that issued an access token only obeys sessions that sign in with it, so a
/// television with nowhere to keep one is told so rather than left half paired.
fn keep_vidaa_pairing(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
    pairing: &vidaa::Pairing,
) -> SdkResult<()> {
    let has_place = shell.endpoint(id)?.secret_handle.is_some() && shell.vault.is_some();
    if pairing.access_token.is_some() && !has_place {
        return Err(SdkError::handler(
            "pairing_not_kept",
            "the television issued a sign-in token but this television has no secret_handle to keep it under",
        ));
    }
    persist_secret(shell, runtime, id, &pairing.to_secret())
}

async fn write_vidaa(
    stream: &mut VidaaStream,
    packet: Result<Vec<u8>, vidaa::VidaaError>,
) -> SdkResult<()> {
    stream
        .write_all(&packet.map_err(protocol)?)
        .await
        .map_err(io_error)
}

/// The host's clock in Unix seconds, which a television checks its credentials against.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or_default()
}

/// Opens one MQTT session and returns it with the client identity the broker accepted.
///
/// The identities are tried in the order a television would want them: the access token it
/// issued when it was paired, the timestamped identity current firmware accepts from a client it
/// has not paired with yet, and the fixed identity of older firmware. A refusal moves on to the
/// next; a television that cannot be reached at all is reported at once.
async fn open_vidaa(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
) -> SdkResult<(VidaaStream, String)> {
    let endpoint = shell.endpoint(id)?;
    let uuid = vidaa::client_id(id);
    let now = unix_now();
    let paired = secret_for(shell, runtime, id)?
        .as_deref()
        .and_then(vidaa::Pairing::from_secret);
    let mut identities = Vec::with_capacity(3);
    if let Some(token) = paired.as_ref().and_then(|pairing| pairing.usable_token(now)) {
        identities.push(vidaa::token_credentials(&uuid, now, token));
    }
    identities.push(vidaa::dynamic_credentials(&uuid, now));
    identities.push(vidaa::static_credentials(uuid));

    let mut last = String::new();
    for credentials in identities {
        let connect = vidaa::encode_connect(&credentials, vidaa::KEEPALIVE_SECS, true);
        let attempt = async {
            let mut stream = connect_vidaa(shell, runtime, endpoint).await?;
            write_vidaa(&mut stream, connect).await?;
            let mut buffer = Vec::new();
            let first = read_vidaa(&mut stream, &mut buffer).await;
            Ok::<_, SdkError>((stream, first))
        };
        let (stream, first) = tokio::time::timeout(shell.request_timeout, attempt)
            .await
            .map_err(|_| {
                SdkError::Timeout("the television did not answer on its MQTT port in time".to_owned())
            })??;
        match first {
            Ok(VidaaRead::ConnAck(0)) => return Ok((stream, credentials.client_id)),
            Ok(VidaaRead::ConnAck(code)) => last = format!("its broker answered with code {code}"),
            Ok(_) => last = "its broker answered with something other than a CONNACK".to_owned(),
            // A broker may close the socket instead of refusing.
            Err(_) => last = "its broker closed the session".to_owned(),
        }
    }
    Err(SdkError::Protocol(format!(
        "the television accepted none of the Vidaa sign-ins: {last}"
    )))
}

/// Opens the TCP or TLS channel one Vidaa session runs on.
async fn connect_vidaa(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    endpoint: &TvEndpoint,
) -> SdkResult<VidaaStream> {
    let address = format!("{}:{}", endpoint.host, endpoint.port);
    let tcp = TcpStream::connect(&address).await.map_err(io_error)?;
    if !endpoint.secure {
        return Ok(Box::new(tcp));
    }
    let bundle = tls_bundle_for(shell, runtime, &endpoint.id)?.ok_or_else(|| {
        SdkError::Tls(
            "a secure vidaa television needs a tls_secret_handle holding its certificate".to_owned(),
        )
    })?;
    let config = vidaa_tls_config(&bundle)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(endpoint.host.clone())
        .map_err(|_| SdkError::Tls("the television's host is not a TLS server name".to_owned()))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|err| SdkError::Tls(format!("the TLS session with the television failed: {err}")))?;
    Ok(Box::new(tls))
}

/// Builds the TLS client from the bundle sealed in the vault.
///
/// The television is trusted through [`PinnedBridgeCertVerifier`] and nothing else: standard
/// validation against the saved certificate, or an exact match with it for a television whose
/// certificate names no address. There is no way to accept a certificate that was not saved.
fn vidaa_tls_config(bundle: &VidaaTlsBundle) -> SdkResult<tokio_rustls::rustls::ClientConfig> {
    use tokio_rustls::rustls;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use wrath_adapter_sdk::tls_pin::PinnedBridgeCertVerifier;

    let unusable = |what: &str, why: String| SdkError::Tls(format!("the Vidaa {what} is not usable: {why}"));
    let pinned: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(bundle.server_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| unusable("television certificate", err.to_string()))?;
    if pinned.is_empty() {
        return Err(unusable("television certificate", "the bundle holds none".to_owned()));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in &pinned {
        // A leaf that is not a CA cannot be a root; it is still pinned by exact match below.
        let _ = roots.add(cert.clone());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = PinnedBridgeCertVerifier::new(roots, pinned, Arc::clone(&provider))?;
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| SdkError::Tls(err.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));

    match (bundle.client_cert_pem.as_deref(), bundle.client_key_pem.as_deref()) {
        (Some(cert_pem), Some(key_pem)) => {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|err| unusable("client certificate", err.to_string()))?;
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
                .map_err(|err| unusable("client key", err.to_string()))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|err| unusable("client certificate", err.to_string()))
        }
        (None, None) => Ok(builder.with_no_client_auth()),
        _ => Err(unusable(
            "client certificate",
            "client_cert_pem and client_key_pem go together".to_owned(),
        )),
    }
}

/// Reads the TLS bundle named by a television's `tls_secret_handle`.
fn tls_bundle_for(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
) -> SdkResult<Option<VidaaTlsBundle>> {
    let Some(handle) = shell.endpoint(id)?.tls_secret_handle.as_deref() else {
        return Ok(None);
    };
    let Some(value) = vault_secret(shell, runtime, id, handle)? else {
        return Ok(None);
    };
    // The parser's message could quote the document, which holds a private key.
    serde_json::from_str(&value)
        .map(Some)
        .map_err(|_| SdkError::Tls("the Vidaa TLS bundle is not the JSON document it should be".to_owned()))
}

/// Reads one MQTT packet, waiting for the rest of a frame when the channel delivered only part.
async fn read_vidaa(stream: &mut VidaaStream, buffer: &mut Vec<u8>) -> SdkResult<VidaaRead> {
    loop {
        if let Some(packet) = take_vidaa_packet(buffer)? {
            return Ok(packet);
        }
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await.map_err(io_error)?;
        if read == 0 {
            return Err(SdkError::Protocol(
                "the television closed the MQTT session".to_owned(),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > vidaa::MAX_PACKET_BYTES * 2 {
            return Err(SdkError::Protocol(
                "the television sent more MQTT bytes than one session may hold".to_owned(),
            ));
        }
    }
}

fn take_vidaa_packet(buffer: &mut Vec<u8>) -> SdkResult<Option<VidaaRead>> {
    let Some((packet, used)) = vidaa::decode_packet(buffer).map_err(protocol)? else {
        return Ok(None);
    };
    let owned = match packet {
        vidaa::Packet::ConnAck { code } => VidaaRead::ConnAck(code),
        vidaa::Packet::Publish { topic, payload } => VidaaRead::Publish {
            topic: topic.to_owned(),
            payload: payload.to_vec(),
        },
        vidaa::Packet::PingResp => VidaaRead::PingResp,
        vidaa::Packet::SubAck { .. } | vidaa::Packet::Other { .. } => VidaaRead::Other,
    };
    buffer.drain(..used);
    Ok(Some(owned))
}

fn protocol(err: vidaa::VidaaError) -> SdkError {
    SdkError::Protocol(err.to_string())
}

fn io_error(err: std::io::Error) -> SdkError {
    SdkError::Io(err)
}
/// Performs one HTTP request against one television and returns its status and body.
async fn perform_http(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
    method: WireMethod,
    path: &str,
    body: Option<&str>,
    headers: &[(String, String)],
) -> SdkResult<(u16, Vec<u8>)> {
    let endpoint = shell.endpoint(id)?;
    shell
        .policy
        .check_host_only(&endpoint.host)
        .map_err(|err| SdkError::EgressDenied(err.to_string()))?;
    // A secure Tizen television serves TLS on its remote-channel port; its device description is
    // plain HTTP on the dialect's clear port.
    let url = if endpoint.dialect == TvDialect::Tizen && endpoint.secure {
        let (path_only, query) = split_query(path);
        endpoint::http_url_with_query(
            &endpoint.host,
            TvDialect::Tizen.default_port(),
            path_only,
            query,
        )
        .map_err(|err| SdkError::Protocol(err.to_string()))?
    } else {
        endpoint.http_url(path)?
    };

    let mut request = match method {
        WireMethod::Get => shell.client.get(&url),
        WireMethod::Post => shell.client.post(&url),
    };
    for (name, value) in headers {
        request = request.header(name, value);
    }
    // The pre-shared key is added here, at the moment the socket is opened, and never earlier.
    if let Some(secret) = secret_for(shell, runtime, id)? {
        if endpoint.dialect == TvDialect::Bravia {
            bravia::validate_psk(&secret).map_err(algebra)?;
            request = request.header(bravia::PSK_HEADER, secret);
        }
    }
    if let Some(body) = body {
        request = request.body(body.to_owned());
    }

    let response = request
        .send()
        .await
        .map_err(|err| SdkError::HttpTransport(err.without_url().to_string()))?;
    shell.hear(id);
    let status = response.status().as_u16();
    let bytes = read_capped(response, MAX_RESPONSE_BYTES).await?;
    Ok((status, bytes))
}

/// Reads a response body, refusing anything over `cap`.
async fn read_capped(mut response: reqwest::Response, cap: usize) -> SdkResult<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| SdkError::HttpTransport(err.without_url().to_string()))?
    {
        if out.len() + chunk.len() > cap {
            return Err(SdkError::PayloadTooLarge {
                limit: cap,
                actual: None,
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Turns one HTTP reply into the updates it means, by handing it to the pure reader its label
/// names.
fn read_http_reply(
    dialect: TvDialect,
    id: &str,
    label: &str,
    status: u16,
    bytes: &[u8],
) -> SdkResult<Vec<TvUpdate>> {
    match dialect {
        TvDialect::Bravia => {
            if !(200..300).contains(&status) {
                return Err(SdkError::HttpStatus {
                    status,
                    detail: "the television refused the call".to_owned(),
                });
            }
            let text = std::str::from_utf8(bytes)
                .map_err(|_| SdkError::Protocol("reply is not valid utf-8".to_owned()))?;
            match bravia::parse_response(text).map_err(algebra)? {
                BraviaResponse::Result { result, .. } => {
                    Ok(codec::updates_from_bravia_result(id, label, &result))
                }
                BraviaResponse::Error { code, message, .. } => Err(SdkError::Protocol(format!(
                    "the television refused the call: {code} {message}"
                ))),
            }
        }
        TvDialect::Roku => {
            if !(200..300).contains(&status) {
                return Err(SdkError::HttpStatus {
                    status,
                    detail: "the television refused the request".to_owned(),
                });
            }
            match label {
                roku::DEVICE_INFO_PATH => Ok(codec::updates_from_roku_device_info(
                    id,
                    &roku::parse_device_info(bytes).map_err(algebra)?,
                )),
                roku::APPS_PATH => Ok(codec::updates_from_roku_apps(
                    id,
                    &roku::parse_apps(bytes).map_err(algebra)?,
                )),
                roku::ACTIVE_APP_PATH => {
                    let app = roku::parse_active_app(bytes).map_err(algebra)?;
                    Ok(codec::updates_from_roku_active_app(id, app.as_ref()))
                }
                roku::MEDIA_PLAYER_PATH => Ok(codec::updates_from_roku_media_player(
                    id,
                    &roku::parse_media_player(bytes).map_err(algebra)?,
                )),
                // A key press or a launch answers with an empty body and means nothing new.
                _ => Ok(Vec::new()),
            }
        }
        TvDialect::Tizen => {
            if !(200..300).contains(&status) {
                return Err(SdkError::HttpStatus {
                    status,
                    detail: "the television refused the request".to_owned(),
                });
            }
            let info = tizen::parse_device_info(bytes).map_err(algebra)?;
            Ok(info
                .power
                .map(|on| TvUpdate::Power {
                    id: id.to_owned(),
                    on,
                })
                .into_iter()
                .collect())
        }
        other => Err(SdkError::Protocol(format!(
            "the {other} dialect does not speak plain http"
        ))),
    }
}

/// Opens a webOS SSAP channel, completes the register handshake and exchanges the planned frames.
///
/// Returns each reply paired with the opaque label of the frame that produced it, so the pure
/// reader can say what the reply means.
async fn run_webos(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
    path: &str,
    frames: &[(String, bool, String)],
) -> SdkResult<Vec<(String, WebosMessage)>> {
    let endpoint = shell.endpoint(id)?;
    shell
        .policy
        .check_host_only(&endpoint.host)
        .map_err(|err| SdkError::EgressDenied(err.to_string()))?;
    let url = endpoint.ws_url(path, "")?;

    let stored = secret_for(shell, runtime, id)?;
    let (mut channel, _response) = connect(&url, shell.request_timeout).await?;
    shell.hear(id);

    channel
        .send(Message::Text(
            webos::register_frame(stored.as_deref())
                .map_err(algebra)?
                .into(),
        ))
        .await
        .map_err(ws_error)?;

    // The handshake decides whether this television is paired at all.
    let paired = loop {
        let Some(text) = next_text(&mut channel, shell.request_timeout).await? else {
            return Err(SdkError::Protocol(
                "the television closed the channel during registration".to_owned(),
            ));
        };
        match webos::parse_message(&text).map_err(algebra)? {
            WebosMessage::Registered { client_key, .. } => {
                if stored.as_deref() != Some(client_key.as_str()) {
                    persist_secret(shell, runtime, id, &client_key)?;
                }
                break true;
            }
            WebosMessage::Error { error, .. } => {
                return Err(SdkError::Protocol(format!(
                    "the television refused registration: {error}"
                )))
            }
            // A subscription push or an unrelated frame before the handshake is not fatal.
            _ => continue,
        }
    };
    if paired {
        fold_and_publish(
            shell,
            runtime,
            vec![TvUpdate::Paired {
                id: id.to_owned(),
                paired: true,
            }],
        )
        .await?;
    }

    let mut replies: Vec<(String, WebosMessage)> = Vec::new();
    for (frame, expect_reply, label) in frames {
        channel
            .send(Message::Text(frame.clone().into()))
            .await
            .map_err(ws_error)?;
        if !expect_reply {
            continue;
        }
        loop {
            let Some(text) = next_text(&mut channel, shell.request_timeout).await? else {
                break;
            };
            let message = webos::parse_message(&text).map_err(algebra)?;
            let answered = matches!(
                message,
                WebosMessage::Response { .. } | WebosMessage::Error { .. }
            );
            replies.push((label.clone(), message));
            if answered {
                break;
            }
        }
    }

    let _ = channel.send(Message::Close(None)).await;
    Ok(replies)
}

/// Opens a Tizen remote channel, captures the pairing token and sends the planned key frames.
async fn run_tizen(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
    path: &str,
    query: &str,
    frames: &[String],
) -> SdkResult<()> {
    let endpoint = shell.endpoint(id)?;
    shell
        .policy
        .check_host_only(&endpoint.host)
        .map_err(|err| SdkError::EgressDenied(err.to_string()))?;

    let token = secret_for(shell, runtime, id)?;
    let mut query = query.to_owned();
    if let Some(token) = token.as_deref() {
        tizen::validate_token(token).map_err(algebra)?;
        if !query.is_empty() {
            query.push('&');
        }
        query.push_str(&endpoint::query_pair("token", token));
    }
    let url = endpoint.ws_url(path, &query)?;

    let (mut channel, _response) = connect(&url, shell.request_timeout).await?;
    shell.hear(id);

    // The channel announces itself before it accepts a key.
    let mut connected = false;
    for _ in 0..8 {
        let Some(text) = next_text(&mut channel, shell.request_timeout).await? else {
            break;
        };
        match tizen::parse_message(&text).map_err(algebra)? {
            TizenMessage::Connected { token: issued } => {
                connected = true;
                if let Some(issued) = issued {
                    if token.as_deref() != Some(issued.as_str()) {
                        persist_secret(shell, runtime, id, &issued)?;
                    }
                }
                break;
            }
            TizenMessage::Ready => {
                connected = true;
                break;
            }
            TizenMessage::Error { message } => {
                return Err(SdkError::Protocol(format!(
                    "the television refused the channel: {message}"
                )))
            }
            TizenMessage::Disconnected => break,
            TizenMessage::Other { .. } => continue,
        }
    }
    if !connected {
        return Err(SdkError::Protocol(
            "the television never opened its remote channel".to_owned(),
        ));
    }

    fold_and_publish(
        shell,
        runtime,
        vec![TvUpdate::Paired {
            id: id.to_owned(),
            paired: true,
        }],
    )
    .await?;

    for frame in frames {
        channel
            .send(Message::Text(frame.clone().into()))
            .await
            .map_err(ws_error)?;
    }
    let _ = channel.send(Message::Close(None)).await;
    Ok(())
}

/// Opens one WebSocket channel.
async fn connect(
    url: &str,
    timeout: Duration,
) -> SdkResult<(
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    tokio_tungstenite::tungstenite::handshake::client::Response,
)> {
    tokio::time::timeout(timeout, tokio_tungstenite::connect_async(url))
        .await
        .map_err(|_| SdkError::HttpTransport("websocket handshake timed out".to_owned()))?
        .map_err(ws_error)
}

/// Reads the next text frame, refusing anything over [`MAX_FRAME_BYTES`].
async fn next_text<S>(channel: &mut S, timeout: Duration) -> SdkResult<Option<String>>
where
    S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        let next = tokio::time::timeout(timeout, channel.next())
            .await
            .map_err(|_| SdkError::HttpTransport("websocket read timed out".to_owned()))?;
        match next {
            Some(Ok(Message::Text(text))) => {
                if text.len() > MAX_FRAME_BYTES {
                    return Err(SdkError::PayloadTooLarge {
                        limit: MAX_FRAME_BYTES,
                        actual: None,
                    });
                }
                return Ok(Some(text.to_string()));
            }
            Some(Ok(Message::Binary(bytes))) => {
                if bytes.len() > MAX_FRAME_BYTES {
                    return Err(SdkError::PayloadTooLarge {
                        limit: MAX_FRAME_BYTES,
                        actual: None,
                    });
                }
                let text = String::from_utf8(bytes.to_vec())
                    .map_err(|_| SdkError::Protocol("frame is not valid utf-8".to_owned()))?;
                return Ok(Some(text));
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
            Some(Ok(Message::Close(_))) | None => return Ok(None),
            Some(Err(err)) => return Err(ws_error(err)),
        }
    }
}

/// Sends one Wake-on-LAN magic packet to the configured destination.
async fn send_magic_packet(shell: &Arc<Shell>, mac: &MacAddress) -> SdkResult<()> {
    endpoint::validate_wol_destination(&shell.broadcast_host)
        .map_err(|err| SdkError::Protocol(err.to_string()))?;
    // The unspecified address is a bind constant, not a host this adapter talks to.
    let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))
        .await
        .map_err(|err| SdkError::Io(std::io::Error::other(err.to_string())))?;
    socket
        .set_broadcast(true)
        .map_err(|err| SdkError::Io(std::io::Error::other(err.to_string())))?;
    let target = format!("{}:{}", shell.broadcast_host, shell.broadcast_port);
    socket
        .send_to(&wol::magic_packet(mac), &target)
        .await
        .map_err(|err| SdkError::Io(std::io::Error::other(err.to_string())))?;
    Ok(())
}

/// Reads one television's pairing credential out of the vault.
fn secret_for(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
) -> SdkResult<Option<String>> {
    let Some(handle) = shell.endpoint(id)?.secret_handle.as_deref() else {
        return Ok(None);
    };
    vault_secret(shell, runtime, id, handle)
}

/// Reads one opaque secret handle for one television out of the vault.
fn vault_secret(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
    handle: &str,
) -> SdkResult<Option<String>> {
    let Some(vault) = shell.vault.as_ref() else {
        return Ok(None);
    };
    let name = normalize_secret_name(handle).map_err(|err| SdkError::Protocol(err.to_string()))?;
    let entry = vault
        .get(runtime.principal(), name)
        .map_err(|err| SdkError::Protocol(err.to_string()))?;
    let Some(entry) = entry else {
        return Ok(None);
    };
    if !entry.metadata.allows_host(&shell.endpoint(id)?.host) {
        return Err(SdkError::Protocol(
            "the vault secret is not allowed for this television's host".to_owned(),
        ));
    }
    let value = entry
        .value
        .as_str()
        .map_err(|err| SdkError::Protocol(err.to_string()))?;
    if value.is_empty() {
        return Ok(None);
    }
    Ok(Some(value.to_owned()))
}

/// Writes a newly issued pairing credential straight back into the vault.
///
/// A webOS client key and a Tizen token are local pairing keys that must survive a reboot without
/// prompting the viewer again, so they are stored as [`SecretKind::RadioKey`], which is the
/// classification the vault treats as persistent.
fn persist_secret(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
    value: &str,
) -> SdkResult<()> {
    let Some(handle) = shell.endpoint(id)?.secret_handle.as_deref() else {
        return Ok(());
    };
    let Some(vault) = shell.vault.as_ref() else {
        return Ok(());
    };
    let name = normalize_secret_name(handle).map_err(|err| SdkError::Protocol(err.to_string()))?;
    let host = shell.endpoint(id)?.host.clone();
    let protocol = match shell.endpoint(id)?.dialect {
        TvDialect::Webos => "lg-webos-client-key",
        TvDialect::Tizen => "samsung-tizen-token",
        TvDialect::Bravia => "sony-bravia-psk",
        TvDialect::Roku => "roku-ecp",
        TvDialect::Vidaa => "vidaa-mqtt",
    };
    vault
        .put(SecretEntry::new(
            runtime.principal().clone(),
            name,
            vec![host],
            SecretKind::RadioKey {
                protocol: protocol.to_owned(),
            },
            SecretValue::from_utf8(value),
            None,
        ))
        .map_err(|err| SdkError::Protocol(err.to_string()))
}

/// How long the adapter waits, while it starts, for the televisions' first answers.
///
/// The hub gives an integration ten seconds to start. A television that is off takes a whole
/// request timeout to say nothing, and one waiting to be paired takes two seconds, so the first
/// round reads them all at once and stops waiting here: the time to start does not grow with
/// the number of televisions.
pub const STARTUP_POLL_WAIT: Duration = Duration::from_secs(6);

/// Why one television's read produced nothing.
enum Unread {
    /// No read could be planned for it.
    Unplanned,
    /// It was asked, and the read failed.
    Failed(SdkError),
}

/// Reads one television's snapshot.
async fn poll_one(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    id: &str,
) -> Result<Vec<TvUpdate>, Unread> {
    let endpoint = shell.endpoint(id).map_err(|_| Unread::Unplanned)?;
    let calls = codec::snapshot_calls(endpoint.dialect, id).map_err(|_| Unread::Unplanned)?;
    // Taken before the read asks anything: a command sent after this makes its answer stale.
    let stamp = shell.lock_fence().read_started();
    let produced = perform_all(shell, runtime, id, &calls)
        .await
        .map_err(Unread::Failed)?;
    // A stale answer is dropped whole; the next round reports the television again.
    if shell.lock_fence().is_current(id, stamp) {
        Ok(produced)
    } else {
        Ok(Vec::new())
    }
}

/// One poll round: every television's snapshot, plus the adapter's own health.
///
/// The televisions are read at the same time, each on its own connection, so one that is slow
/// or silent holds up nobody else. With `patience`, the round stops waiting when it runs out:
/// a television still unanswered is given up on for this round and reported as not connected.
async fn poll_round(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    patience: Option<Duration>,
) -> bool {
    let mut reads: FuturesUnordered<_> = shell
        .endpoints
        .keys()
        .map(|id| async move { (id, poll_one(shell, runtime, id).await) })
        .collect();
    let deadline = patience.map(|patience| tokio::time::Instant::now() + patience);
    let mut answered = BTreeMap::new();
    loop {
        let next = match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, reads.next()).await {
                Ok(next) => next,
                Err(_) => break,
            },
            None => reads.next().await,
        };
        let Some((id, outcome)) = next else {
            break;
        };
        answered.insert(id, outcome);
    }
    // Whatever is still being read is given up on here.
    drop(reads);

    let mut updates: Vec<TvUpdate> = Vec::new();
    let mut ok = true;
    let mut failed: Option<String> = None;
    for id in shell.endpoints.keys() {
        let unread = match answered.remove(id) {
            Some(Ok(mut produced)) => {
                // Each television answers or not on its own, so the status can say which.
                runtime.device_connected(id);
                updates.append(&mut produced);
                continue;
            }
            Some(Err(Unread::Unplanned)) => None,
            Some(Err(Unread::Failed(err))) => Some(err),
            None => Some(SdkError::Timeout(
                "the television had not answered when the round stopped waiting".to_owned(),
            )),
        };
        if let Some(err) = unread {
            runtime.device_not_connected(id, &err);
        }
        ok = false;
        failed = Some(id.clone());
    }

    updates.push(if ok {
        TvUpdate::PollSucceeded
    } else {
        TvUpdate::PollFailed { id: failed }
    });

    fold_and_publish(shell, runtime, updates).await.is_ok() && ok
}

/// Folds updates into the pure state and publishes the deltas they produced.
///
/// A television heard from for the first time is listed here: its configuration is folded in
/// again first, so everything known about it is published. A delta for a television not listed
/// yet, or the status before any television is, is not published, and the codec forgets it sent
/// it, so it is published once the television answers.
async fn fold_and_publish(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    mut updates: Vec<TvUpdate>,
) -> SdkResult<()> {
    let deltas = {
        let mut state = shell.lock_state();
        let mut listing = shell.listing.lock().unwrap_or_else(|err| err.into_inner());
        let newly: Vec<String> = listing.heard.difference(&listing.listed).cloned().collect();
        for id in newly {
            if let Some(tv) = shell.endpoints.get(&id) {
                updates.insert(0, configured(tv));
            }
            listing.listed.insert(id);
        }
        let mut all: Vec<ThingDelta> = Vec::new();
        for update in updates {
            let (next, produced) = shell.codec.step(&state, update);
            *state = next;
            all.extend(produced);
        }
        all.retain(|delta| match delta {
            ThingDelta::Upsert { key, schemas, .. } => {
                let listed = listing.lists(key);
                if !listed {
                    for schema in schemas {
                        state
                            .emitted
                            .remove(&format!("{}#{}", key.as_str(), schema.as_str()));
                    }
                }
                listed
            }
            ThingDelta::Emit { key, .. } => listing.lists(key),
            ThingDelta::Remove { .. } => true,
        });
        all
    };
    publish(shell, runtime, deltas)
}

/// Turns deltas into mounted things and bus facts.
fn publish(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    deltas: Vec<ThingDelta>,
) -> SdkResult<()> {
    for delta in deltas {
        match delta {
            ThingDelta::Upsert {
                key,
                schemas,
                state,
            } => {
                let Some(primary) = schemas.first().cloned() else {
                    continue;
                };
                let handle = ensure_mounted(shell, runtime, &key, &schemas)?;
                emit_fact(runtime, &handle, schema_name(primary.as_str())?, state)?;
            }
            ThingDelta::Emit {
                key,
                schema,
                payload,
            } => {
                let handle = ensure_mounted(shell, runtime, &key, std::slice::from_ref(&schema))?;
                emit_fact(runtime, &handle, schema_name(schema.as_str())?, payload)?;
            }
            // The public core API exposes no unmount, so a removed thing keeps its path and its
            // last retained fact; it simply stops receiving new ones.
            ThingDelta::Remove { .. } => {}
        }
    }
    Ok(())
}

/// Mounts a thing under the owned prefix, or returns the handle already mounted there.
fn ensure_mounted(
    shell: &Arc<Shell>,
    runtime: &AdapterRuntime<Arc<Shell>>,
    key: &ThingKey,
    schemas: &[SchemaTag],
) -> SdkResult<wrath_adapter_sdk::ThingHandle> {
    let path = format!("{}/{}", shell.owned_prefix, key.as_str());
    if let Some(handle) = runtime.thing(&path) {
        return Ok(handle);
    }
    let emitted = schemas
        .iter()
        .map(|tag| schema_name(tag.as_str()))
        .collect::<SdkResult<Vec<SchemaName>>>()?;
    runtime.mount_thing(path, emitted, shell.accepted.clone())
}

/// Emits one fact, always stamped as external untrusted data.
fn emit_fact(
    runtime: &AdapterRuntime<Arc<Shell>>,
    handle: &wrath_adapter_sdk::ThingHandle,
    schema: SchemaName,
    payload: Value,
) -> SdkResult<()> {
    let event = Event::fact(
        handle.id(),
        handle.path().clone(),
        schema,
        payload,
        runtime.principal().clone(),
        Origin::ExternalUntrusted,
    );
    runtime.ctx().emit(event)?;
    Ok(())
}

/// Polls every television on the configured interval until shutdown.
async fn run_poll_loop(shell: Arc<Shell>, runtime: AdapterRuntime<Arc<Shell>>) -> SdkResult<()> {
    let mut shutdown = runtime.shutdown();
    let mut ticker = tokio::time::interval(shell.poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick of a fresh interval fires immediately, and `on_init` has already polled:
    // consume it so a television is not polled twice at startup.
    ticker.tick().await;

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let _ = poll_round(&shell, &runtime, None).await;
            }
            _ = shutdown.changed() => {
                return Ok(());
            }
        }
    }
}

/// Splits a planned path into its path and query halves.
fn split_query(path: &str) -> (&str, &str) {
    match path.split_once('?') {
        Some((path, query)) => (path, query),
        None => (path, ""),
    }
}

/// Strips the owned prefix from a bus path and validates the remainder as a thing key.
fn relative_key(path: &str, owned_prefix: &str) -> SdkResult<ThingKey> {
    let trimmed = path.trim_start_matches('/');
    let prefix = owned_prefix.trim_matches('/');
    let rest = trimmed
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or_else(|| SdkError::handler("unknown_thing", "path is outside this adapter"))?;
    ThingKey::new(rest).map_err(algebra)
}

/// Parses a schema tag into a core schema name.
fn schema_name(tag: &str) -> SdkResult<SchemaName> {
    SchemaName::parse(tag).map_err(SdkError::Core)
}

/// Maps a pure-algebra error onto the SDK error a handler reports.
fn algebra(err: AlgebraError) -> SdkError {
    match err {
        AlgebraError::UnknownThing { .. } => SdkError::handler("unknown_thing", err.to_string()),
        AlgebraError::UnsupportedCommand { .. } => {
            SdkError::handler("unsupported_command", err.to_string())
        }
        AlgebraError::InvalidKey { .. } | AlgebraError::InvalidSchemaTag { .. } => {
            SdkError::handler("invalid_key", err.to_string())
        }
        other => SdkError::Protocol(other.to_string()),
    }
}

fn ws_error(err: tokio_tungstenite::tungstenite::Error) -> SdkError {
    SdkError::HttpTransport(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tv() -> TvEndpoint {
        TvEndpoint::new("living-room", TvDialect::Roku, "192.168.1.20").expect("endpoint")
    }

    #[test]
    fn schema_descriptors_carry_the_documented_flags() {
        let player = media_player_schema().expect("descriptor");
        assert!(player.retained);
        assert_eq!(player.safety, SafetyClass::Standard);
        assert_eq!(
            player.description,
            "Normalized media player state and control"
        );

        let television = tv_schema().expect("descriptor");
        assert!(television.retained);
        assert_eq!(television.safety, SafetyClass::Standard);
        assert_eq!(
            television.description,
            "Normalized television power, input and remote-key state and control"
        );

        let request = tv_request_schema().expect("descriptor");
        assert!(!request.retained, "a command schema is not retained");
        assert_eq!(request.safety, SafetyClass::Standard);

        let status = status_schema().expect("descriptor");
        assert!(status.retained);
        assert_eq!(status.safety, SafetyClass::Standard);

        assert_eq!(tv_schemas().expect("descriptors").len(), 4);
    }

    #[test]
    fn the_tv_descriptor_matches_the_one_the_homekit_controller_registers() {
        // Reproduced here as a literal so a drift in `schema::tv_json_schema` is a failing test
        // rather than a mount-time registration conflict.
        let expected = json!({
            "type": "object",
            "properties": {
                "on": { "type": "boolean" },
                "active_identifier": { "type": "integer", "minimum": 0 },
                "configured_name": { "type": "string" },
                "sleep_discovery_mode": { "type": "string" },
                "level": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "closed_captions": { "type": "boolean" },
                "picture_mode": { "type": "string" },
                "power_mode_selection": { "type": "string" },
                "remote_key": { "type": "string" }
            }
        });
        assert_eq!(tv_schema().expect("descriptor").json_schema, expected);
    }

    #[test]
    fn a_default_configuration_validates() {
        let config = TvConfig::new([tv()]).expect("valid");
        assert_eq!(config.name, DEFAULT_NAME);
        assert_eq!(config.owned_prefix, DEFAULT_OWNED_PREFIX);
        assert_eq!(config.poll_interval, DEFAULT_POLL_INTERVAL);
        assert_eq!(config.egress_cidrs, DEFAULT_DEVICE_CIDRS);
        assert_eq!(config.broadcast_host, endpoint::LIMITED_BROADCAST_HOST);
        assert_eq!(config.broadcast_port, DEFAULT_BROADCAST_PORT);
        assert!(config.vault.is_none());
        assert_eq!(
            config
                .with_poll_interval(Duration::from_millis(10))
                .poll_interval,
            MIN_POLL_INTERVAL
        );
    }

    #[test]
    fn a_configuration_refuses_unsafe_televisions_and_hosts() {
        assert!(TvConfig::new(Vec::new()).is_err(), "no televisions");

        let public = TvEndpoint::new("tv", TvDialect::Roku, "8.8.8.8");
        assert!(public.is_err(), "a public host is refused");

        let metadata = TvEndpoint::new("tv", TvDialect::Roku, "169.254.169.254");
        assert!(metadata.is_err(), "a metadata address is refused");

        let bad_id = TvConfig::new([
            TvEndpoint::new("../etc", TvDialect::Roku, "192.168.1.20").expect("endpoint")
        ]);
        assert!(bad_id.is_err(), "an unsafe identifier is refused");

        let zero_port = TvConfig::new([tv().with_port(0)]);
        assert!(zero_port.is_err(), "port 0 is refused");

        let bad_broadcast = TvConfig::new([tv()])
            .expect("valid")
            .with_broadcast("8.8.8.8", 9);
        assert!(
            bad_broadcast.is_err(),
            "a public broadcast destination is refused"
        );

        let no_egress = TvConfig::new([tv()])
            .expect("valid")
            .with_egress_cidrs(Vec::<String>::new());
        assert!(no_egress.validate().is_err());

        let bad_prefix = TvConfig::new([tv()])
            .expect("valid")
            .with_owned_prefix("tv");
        assert!(bad_prefix.validate().is_err());
    }

    #[test]
    fn a_secret_handle_must_be_an_opaque_vault_reference() {
        assert!(
            TvConfig::new([tv().with_secret_handle("secret://living-room")]).is_err(),
            "a handle with no vault behind it is refused"
        );

        let vault = Arc::new(VaultStore::in_memory());

        // The vault is supplied after `new`, which is why a handle cannot be configured through
        // `new` alone; a deployment that keeps credentials builds the value and then validates it.
        let mut with_vault = TvConfig::new([tv()]).expect("valid");
        with_vault.tvs[0].secret_handle = Some("secret://living-room".to_owned());
        with_vault.vault = Some(Arc::clone(&vault));
        assert!(with_vault.validate().is_ok());

        let mut raw = TvConfig::new([tv()]).expect("valid");
        raw.tvs[0].secret_handle = Some("hunter2".to_owned());
        raw.vault = Some(Arc::clone(&vault));
        assert!(raw.validate().is_err(), "a raw credential is refused");

        // A deployment that keeps credentials hands its vault over with the televisions.
        let paired = TvConfig::with_vault_for([tv().with_secret_handle("secret://living-room")], Arc::clone(&vault))
            .expect("a television with a saved key and the vault that keeps it");
        assert!(paired.validate().is_ok());
        assert!(
            TvConfig::with_vault_for([tv().with_secret_handle("hunter2")], vault).is_err(),
            "a raw credential is refused"
        );
    }

    #[test]
    fn a_secure_endpoint_moves_to_the_dialects_tls_port() {
        let endpoint = TvEndpoint::new("tv", TvDialect::Webos, "192.168.1.20")
            .expect("endpoint")
            .with_secure(true);
        assert_eq!(endpoint.port, endpoint::DEFAULT_WEBOS_SECURE_PORT);
        assert_eq!(
            endpoint.ws_url(webos::SSAP_PATH, "").expect("url"),
            "wss://192.168.1.20:3001/"
        );

        let roku = TvEndpoint::new("tv", TvDialect::Roku, "192.168.1.20")
            .expect("endpoint")
            .with_secure(true);
        assert_eq!(
            roku.port,
            endpoint::DEFAULT_ROKU_PORT,
            "roku has no tls port"
        );
    }

    #[test]
    fn endpoint_urls_are_built_from_validated_parts() {
        let endpoint = tv();
        assert_eq!(
            endpoint.http_url("/query/apps").expect("url"),
            "http://192.168.1.20:8060/query/apps"
        );
        assert_eq!(
            endpoint
                .http_url("/launch/12?contentID=a%20b")
                .expect("url"),
            "http://192.168.1.20:8060/launch/12?contentID=a%20b"
        );
        assert!(endpoint.http_url("/x?y=1#frag").is_err());
        assert!(endpoint.http_url("/../admin").is_err());

        let hostile = TvEndpoint::new("tv", TvDialect::Roku, "8.8.8.8");
        assert!(hostile.is_err());
    }

    #[test]
    fn a_hardware_address_is_parsed_once_at_configuration_time() {
        let endpoint = tv().with_mac("a4:cf:12:34:56:78").expect("mac");
        assert_eq!(
            endpoint.mac.map(|mac| mac.to_canonical()).as_deref(),
            Some("a4:cf:12:34:56:78")
        );
        assert!(tv().with_mac("nonsense").is_err());
        assert!(tv().with_mac("ff:ff:ff:ff:ff:ff").is_err());
    }

    #[test]
    fn bus_paths_are_reduced_to_relative_thing_keys() {
        assert_eq!(
            relative_key("/tv/tvs/living-room", "/tv")
                .expect("key")
                .as_str(),
            "tvs/living-room"
        );
        assert!(relative_key("/other/tvs/living-room", "/tv").is_err());
        assert!(relative_key("/tv", "/tv").is_err());
        assert!(relative_key("/tv/tvs/../etc", "/tv").is_err());
    }

    #[test]
    fn a_planned_path_splits_into_a_path_and_a_query() {
        assert_eq!(split_query("/query/apps"), ("/query/apps", ""));
        assert_eq!(
            split_query("/launch/12?contentID=a"),
            ("/launch/12", "contentID=a")
        );
    }

    #[test]
    fn building_an_adapter_needs_no_runtime() {
        let config = TvConfig::new([tv()]).expect("valid");
        let adapter = build_tv_adapter(config).expect("adapter builds");
        let manifest = adapter.manifest();
        assert_eq!(manifest.name, DEFAULT_NAME);
        assert_eq!(manifest.owned_prefix.as_str(), DEFAULT_OWNED_PREFIX);
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|name| name.as_str() == "tv@1"));
        assert!(manifest
            .schemas_accepted
            .iter()
            .any(|name| name.as_str() == "tv.request@1"));
        assert!(manifest
            .schemas_emitted
            .iter()
            .any(|name| name.as_str() == "tv.status@1"));
        assert_eq!(adapter.config().tvs.len(), 1);
    }
}
