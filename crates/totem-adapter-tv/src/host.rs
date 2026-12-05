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
//! [`EgressPolicy`](totem_adapter_sdk::http::EgressPolicy) before a socket is opened. A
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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, Stream, StreamExt};
use serde_json::{json, Value};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;
use totem_adapter_media::schema::MediaCommand;
use totem_adapter_sdk::app::{
    AdapterApp, AdapterAppBuilder, AdapterRuntime, HandlerResponse, RequestContext,
};
use totem_adapter_sdk::error::{SdkError, SdkResult};
use totem_adapter_sdk::http::EgressPolicy;
use totem_adapter_sdk::pure::{AlgebraError, PureReducer, SchemaTag, ThingDelta, ThingKey};
use totem_adapter_sdk::totem_core::{
    Adapter, AdapterContext, AdapterManifest, CoreError, Event, Origin, SafetyClass, Schema,
    SchemaName, SchemaPattern,
};
use totem_adapter_sdk::{FenceStamp, StateFence};
use totem_adapter_vault::{
    is_valid_secret_name, normalize_secret_name, SecretEntry, SecretKind, SecretValue, VaultStore,
};

use crate::bravia::{self, BraviaResponse};
use crate::codec::{self, TvCall, TvCodec, TvCodecState, TvRequest, TvUpdate, WireMethod};
use crate::dialect::TvDialect;
use crate::endpoint;
use crate::roku;
use crate::schema;
use crate::tizen::{self, TizenMessage};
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
/// This is byte-for-byte the descriptor `totem-adapter-media` registers, because the core refuses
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
/// This is byte-for-byte the descriptor `totem-adapter-homekit-controller` registers, for the same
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
            let _ = poll_round(&shell, &runtime).await;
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
            TvCall::WakeOnLan { mac } => {
                send_magic_packet(shell, mac).await?;
                updates.push(TvUpdate::WakeSent { id: id.to_owned() });
                index += 1;
            }
        }
    }

    Ok(updates)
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

/// One poll round: every television's snapshot, plus the adapter's own health.
async fn poll_round(shell: &Arc<Shell>, runtime: &AdapterRuntime<Arc<Shell>>) -> bool {
    let mut updates: Vec<TvUpdate> = Vec::new();
    let mut ok = true;
    let mut failed: Option<String> = None;
    let mut reason: Option<String> = None;

    let ids: Vec<String> = shell.endpoints.keys().cloned().collect();
    for id in &ids {
        let Ok(endpoint) = shell.endpoint(id) else {
            ok = false;
            continue;
        };
        let calls = match codec::snapshot_calls(endpoint.dialect) {
            Ok(calls) => calls,
            Err(_) => {
                ok = false;
                failed = Some(id.clone());
                continue;
            }
        };
        // Taken before the round asks anything: a command sent after this makes its answer stale.
        let stamp = shell.lock_fence().read_started();
        match perform_all(shell, runtime, id, &calls).await {
            Ok(mut produced) => {
                // A stale answer is dropped whole; the next round reports the television again.
                if shell.lock_fence().is_current(id, stamp) {
                    updates.append(&mut produced);
                }
            }
            Err(err) => {
                reason.get_or_insert_with(|| err.to_string());
                ok = false;
                failed = Some(id.clone());
            }
        }
    }

    updates.push(if ok {
        TvUpdate::PollSucceeded
    } else {
        TvUpdate::PollFailed { id: failed }
    });

    if ok {
        runtime.connected();
    } else {
        runtime.not_connected(
            reason
                .as_deref()
                .unwrap_or("the device did not answer as expected"),
        );
    }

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
) -> SdkResult<totem_adapter_sdk::ThingHandle> {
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
    handle: &totem_adapter_sdk::ThingHandle,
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
                let _ = poll_round(&shell, &runtime).await;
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
