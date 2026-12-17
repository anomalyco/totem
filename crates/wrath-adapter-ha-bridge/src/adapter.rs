//! `HaBridgeAdapter`: clean-room Home Assistant WebSocket bridge implementing `wrath_adapter_sdk::wrath_core::Adapter`.
//!
//! Compiles strictly against `wrath-core`'s hardened public `AdapterContext` API:
//! - Honestly declares [`SecretMode::DirectLocalOnly`] for local long-lived tokens (enforced
//!   against private CIDRs and validated `ws_url`) or [`SecretMode::OpaqueHandle`] for
//!   brokered remote credentials (automatically tagged [`PrincipalKind::ExternalUntrusted`]).
//! - Uses real current grant timestamps (`monotonic_utc_now()` — never forged future dates)
//!   and requests explicit [`BusAction::RegisterSchema`] on `/system/bus`.
//! - Rejects requests immediately while disconnected/unsynced, drops any request whose
//!   `timestamp + deadline_ms` has expired before sending `call_service`, runs periodic
//!   keepalive `ping`/`pong`, and drains `in_flight` on disconnect.
//! - Reconciles `id:` -> `uid:` bindings consistently across live `state_changed` events and
//!   reconnect resyncs while preserving every Thing's immutable [`ThingId`].

use wrath_adapter_sdk::health::{publish_health_quietly, HealthReport, HealthTracker};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use tokio::sync::{watch, Notify};
use wrath_adapter_sdk::wrath_core::{
    is_strictly_local_cidr, Adapter, AdapterContext, AdapterManifest, BusAction, CoreError,
    DeliveryClass, EgressRule, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    Path, PathGlob, PrincipalId, PrincipalKind, RouteFilter, SafetyClass, SandboxCapability,
    SchemaName, SchemaPattern, SecretMode, SubscriberClass, Subscription, ThingId,
};
use tracing::{debug, info, warn};

use crate::error::BridgeError;
use crate::projection::{
    build_thing_path_with_leaf, detect_state_temperature_unit, light_supports_brightness,
    project_ha_state_with_context, resolve_leaf_segment, sanitize_path_segment, schemas_for_state,
    service_confirmation_payload, should_bridge_entity, slugify_friendly_name, stable_ha_key,
    translate_request_to_service_with_unit, HaDomain, HaServiceCall, TemperatureUnit,
};
use crate::protocol::{
    HaApiError, HaAreaRecord, HaClientMessage, HaConfigRecord, HaDeviceItem, HaRegistryItem,
    HaServerMessage, HaServiceTarget, HaStateChangedData, HaStateObject,
};
use crate::schemas::{
    accepted_schema_names, emitted_schema_names, register_standard_schemas, schema_brightness,
    schema_cover, schema_ha_confirmation, schema_ha_error, schema_lock,
};
use crate::transport::{TungsteniteTransport, WsConnection, WsTransport};

/// Resolver trait backing opaque credential handles (`secret://...`) so raw long-lived
/// Home Assistant tokens can be provided by an external vault or egress broker.
pub trait SecretResolver: Send + Sync + 'static {
    /// Resolves `handle` into the bearer token string used exclusively for the WS `auth` frame.
    fn resolve(&self, handle: &str) -> Result<String, BridgeError>;
}

/// In-memory [`SecretResolver`] holding a single local token.
pub struct StaticSecretResolver {
    token: String,
}

impl StaticSecretResolver {
    /// Creates a resolver returning `token`.
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
        }
    }
}

impl fmt::Debug for StaticSecretResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticSecretResolver")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl SecretResolver for StaticSecretResolver {
    fn resolve(&self, _handle: &str) -> Result<String, BridgeError> {
        Ok(self.token.clone())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TokenCustody {
    DirectLocalOnly,
    OpaqueHandle,
}

/// Credential configuration for Home Assistant WebSocket authentication.
///
/// - [`Self::from_token`] holds raw token bytes in-process and honestly declares
///   [`SecretMode::DirectLocalOnly`] (strictly restricted to private LAN CIDRs by the
///   Exfiltration Triangle invariant).
/// - [`Self::opaque_handle`] references an external brokered handle and declares
///   [`SecretMode::OpaqueHandle`].
///
/// `Debug` strictly redacts secret material and prints only the handle and custody mode.
#[derive(Clone)]
pub struct SecretToken {
    handle: String,
    custody: TokenCustody,
    resolver: Arc<dyn SecretResolver>,
}

impl SecretToken {
    /// Creates a brokered opaque handle backed by an external [`SecretResolver`], declaring
    /// [`SecretMode::OpaqueHandle`] in the Adapter manifest.
    pub fn opaque_handle(handle: impl Into<String>, resolver: Arc<dyn SecretResolver>) -> Self {
        Self {
            handle: handle.into(),
            custody: TokenCustody::OpaqueHandle,
            resolver,
        }
    }

    /// Creates a direct local token credential declaring [`SecretMode::DirectLocalOnly`]
    /// (valid only with strictly private-CIDR [`EgressRule::LocalOnly`]).
    pub fn from_token(handle: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            handle: handle.into(),
            custody: TokenCustody::DirectLocalOnly,
            resolver: Arc::new(StaticSecretResolver::new(token)),
        }
    }

    /// Returns the non-sensitive handle string declared in the Adapter manifest.
    pub fn handle(&self) -> &str {
        &self.handle
    }

    /// Returns the honest [`SecretMode`] matching how this credential is held.
    pub fn secret_mode(&self) -> SecretMode {
        match self.custody {
            TokenCustody::DirectLocalOnly => SecretMode::DirectLocalOnly {
                handle: self.handle.clone(),
            },
            TokenCustody::OpaqueHandle => SecretMode::OpaqueHandle {
                handle: self.handle.clone(),
            },
        }
    }

    /// Resolves the raw token solely for constructing the ephemeral WebSocket `auth` frame.
    pub(crate) fn resolve(&self) -> Result<String, BridgeError> {
        self.resolver.resolve(&self.handle)
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match self.custody {
            TokenCustody::DirectLocalOnly => "direct_local_only",
            TokenCustody::OpaqueHandle => "opaque_handle",
        };
        f.debug_struct("SecretToken")
            .field("handle", &self.handle)
            .field("mode", &mode)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Exponential backoff policy governing WebSocket reconnection after disconnects.
#[derive(Debug, Clone, PartialEq)]
pub struct ReconnectPolicy {
    /// Delay before the first reconnect attempt.
    pub initial_delay: Duration,
    /// Upper cap on reconnect backoff delay.
    pub max_delay: Duration,
    /// Multiplicative factor applied on consecutive failures (clamped to `>= 1.0`).
    pub multiplier: f64,
    /// Whether to retry after `auth_invalid` (defaults to `false` to fail fast on bad tokens).
    pub retry_on_auth_failure: bool,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(30),
            multiplier: 2.0,
            retry_on_auth_failure: false,
        }
    }
}

impl ReconnectPolicy {
    /// Computes the exponential backoff delay for `attempt` (0-indexed).
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let factor = self.multiplier.max(1.0);
        let mult = factor.powi(attempt.min(30) as i32);
        let raw_secs = self.initial_delay.as_secs_f64() * mult;
        let capped = raw_secs.min(self.max_delay.as_secs_f64());
        Duration::from_secs_f64(capped.max(0.0))
    }
}

/// Configuration for [`HaBridgeAdapter`].
#[derive(Debug, Clone)]
pub struct HaBridgeConfig {
    /// Target Home Assistant WebSocket URL (e.g. `ws://127.0.0.1:8123/api/websocket`).
    pub ws_url: String,
    /// Credential handle / resolver providing the Home Assistant long-lived access token.
    pub token: SecretToken,
    /// Path prefix owned by this bridge Adapter (defaults to `/ha`).
    pub owned_prefix: Path,
    /// Principal identity of this bridge Adapter (defaults to `/adapters/ha-bridge`).
    pub principal: PrincipalId,
    /// Sandbox egress rule declared in the Adapter manifest (defaults to private LAN/loopback CIDRs).
    pub egress: EgressRule,
    /// Reconnection backoff policy.
    pub reconnect: ReconnectPolicy,
    /// Timeout applied to individual handshake and initial-sync RPC round-trips.
    pub sync_timeout: Duration,
    /// Periodic keepalive `ping` interval (`None` disables periodic pings).
    pub keepalive_interval: Option<Duration>,
    /// Maximum time to wait for a `pong` reply before treating the connection as dead.
    pub pong_timeout: Duration,
    /// Optional domain allow-list; `None` bridges all domains.
    pub domain_filter: Option<Vec<HaDomain>>,
    /// Include entities marked `hidden_by` or `entity_category` `"diagnostic"` / `"config"`
    /// in Home Assistant's entity registry (defaults to `false`).
    pub include_diagnostics: bool,
    /// Include Home Assistant internal/meta domains (`automation`, `update`, `tts`, `todo`,
    /// `sun`, `weather`, `person`, etc.) and unassigned read-only sensors (defaults to `false`).
    pub include_meta_domains: bool,
}

impl HaBridgeConfig {
    /// Creates a default local-network bridge configuration targeting `ws_url`.
    pub fn new(ws_url: impl Into<String>, token: SecretToken) -> Self {
        Self {
            ws_url: ws_url.into(),
            token,
            owned_prefix: Path::new("/ha").expect("static prefix valid"),
            principal: PrincipalId::new("/adapters/ha-bridge")
                .expect("static bridge principal valid"),
            egress: EgressRule::LocalOnly {
                cidrs: vec![
                    "127.0.0.1/32".to_string(),
                    "10.0.0.0/8".to_string(),
                    "172.16.0.0/12".to_string(),
                    "192.168.0.0/16".to_string(),
                ],
            },
            reconnect: ReconnectPolicy::default(),
            sync_timeout: Duration::from_secs(10),
            keepalive_interval: Some(Duration::from_secs(30)),
            pong_timeout: Duration::from_secs(10),
            domain_filter: None,
            include_diagnostics: false,
            include_meta_domains: false,
        }
    }

    pub fn with_owned_prefix(mut self, prefix: Path) -> Self {
        self.owned_prefix = prefix;
        self
    }

    pub fn with_principal(mut self, principal: PrincipalId) -> Self {
        self.principal = principal;
        self
    }

    pub fn with_egress(mut self, egress: EgressRule) -> Self {
        self.egress = egress;
        self
    }

    pub fn with_reconnect(mut self, reconnect: ReconnectPolicy) -> Self {
        self.reconnect = reconnect;
        self
    }

    pub fn with_sync_timeout(mut self, timeout: Duration) -> Self {
        self.sync_timeout = timeout;
        self
    }

    pub fn with_keepalive(mut self, interval: Option<Duration>, pong_timeout: Duration) -> Self {
        self.keepalive_interval = interval;
        self.pong_timeout = pong_timeout;
        self
    }

    pub fn with_domain_filter(mut self, domains: Vec<HaDomain>) -> Self {
        self.domain_filter = Some(domains);
        self
    }

    /// Opts into bridging HA `hidden_by`, `"diagnostic"`, and `"config"` registry entities.
    pub fn with_include_diagnostics(mut self, include: bool) -> Self {
        self.include_diagnostics = include;
        self
    }

    /// Opts into bridging HA internal/meta domains and unassigned read-only sensors.
    pub fn with_include_meta_domains(mut self, include: bool) -> Self {
        self.include_meta_domains = include;
        self
    }

    /// Validates `ws_url` against `egress` and checks manifest sandbox invariants
    /// (including the Exfiltration Triangle and strictly-local CIDR checks).
    pub fn validate(&self) -> Result<(), BridgeError> {
        validate_ws_url_against_egress(&self.ws_url, &self.egress)?;
        let manifest = HaBridgeAdapter::build_manifest(self);
        manifest
            .validate()
            .map_err(|e| BridgeError::Config(e.to_string()))?;
        Ok(())
    }
}

/// Validates that `ws_url` is a well-formed `ws://` or `wss://` endpoint strictly covered by `egress`.
///
/// - Rejects embedded userinfo (`user:pass@host`) and malformed authorities.
/// - For [`EgressRule::None`], rejects all URLs.
/// - For [`EgressRule::LocalOnly`], enforces that every declared CIDR satisfies
///   [`is_strictly_local_cidr`] and that the URL host is a literal IP inside one of those CIDRs
///   (or `localhost` when a loopback CIDR is declared), preventing DNS rebinding.
/// - For [`EgressRule::HostPattern`], requires `wss://` (TLS) and an explicit matching host pattern.
pub fn validate_ws_url_against_egress(
    ws_url: &str,
    egress: &EgressRule,
) -> Result<(), BridgeError> {
    let (is_tls, rest) = if let Some(r) = ws_url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = ws_url.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err(BridgeError::Config(format!(
            "ws_url '{ws_url}' must use 'ws://' or 'wss://' scheme"
        )));
    };

    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .trim();
    if authority.is_empty() {
        return Err(BridgeError::Config(
            "ws_url is missing host authority".to_string(),
        ));
    }
    if authority.contains('@') {
        return Err(BridgeError::Config(
            "ws_url must not contain embedded userinfo credentials".to_string(),
        ));
    }

    let host = extract_host_from_authority(authority)?;

    match egress {
        EgressRule::None => Err(BridgeError::Config(
            "egress rule is None; outbound WebSocket connections are forbidden".to_string(),
        )),
        EgressRule::LocalOnly { cidrs } => {
            if cidrs.is_empty() {
                return Err(BridgeError::Config(
                    "LocalOnly egress rule has no permitted CIDRs".to_string(),
                ));
            }
            for cidr in cidrs {
                if !is_strictly_local_cidr(cidr) {
                    return Err(BridgeError::Config(format!(
                        "CIDR '{cidr}' in LocalOnly egress is not a strictly private/local range"
                    )));
                }
            }

            if host.eq_ignore_ascii_case("localhost") {
                let v4_loop: IpAddr = "127.0.0.1".parse().expect("static loopback valid");
                let v6_loop: IpAddr = "::1".parse().expect("static ipv6 loopback valid");
                let allowed = cidrs
                    .iter()
                    .any(|c| ip_matches_cidr(v4_loop, c) || ip_matches_cidr(v6_loop, c));
                if !allowed {
                    return Err(BridgeError::Config(
                        "ws_url host 'localhost' is not covered by declared LocalOnly CIDRs"
                            .to_string(),
                    ));
                }
                return Ok(());
            }

            let ip: IpAddr = host.parse().map_err(|_| {
                BridgeError::Config(format!(
                    "ws_url host '{host}' must be a literal private IP (or 'localhost') under LocalOnly egress to prevent DNS rebinding"
                ))
            })?;

            if !cidrs.iter().any(|c| ip_matches_cidr(ip, c)) {
                return Err(BridgeError::Config(format!(
                    "ws_url IP '{ip}' is outside declared LocalOnly CIDRs"
                )));
            }
            Ok(())
        }
        EgressRule::HostPattern { hosts } => {
            if !is_tls {
                return Err(BridgeError::Config(
                    "internet HostPattern egress requires encrypted 'wss://' scheme".to_string(),
                ));
            }
            if hosts.is_empty() {
                return Err(BridgeError::Config(
                    "HostPattern egress rule has no permitted hosts".to_string(),
                ));
            }
            let host_lower = host.to_ascii_lowercase();
            let matched = hosts.iter().any(|pat| {
                let pat_lower = pat.trim().to_ascii_lowercase();
                if pat_lower.is_empty() || pat_lower == "*" {
                    return false;
                }
                if pat_lower == host_lower {
                    return true;
                }
                if let Some(suffix) = pat_lower.strip_prefix("*.") {
                    return host_lower == suffix || host_lower.ends_with(&format!(".{suffix}"));
                }
                false
            });
            if !matched {
                return Err(BridgeError::Config(format!(
                    "ws_url host '{host}' does not match any declared HostPattern egress entry"
                )));
            }
            Ok(())
        }
    }
}

fn extract_host_from_authority(authority: &str) -> Result<&str, BridgeError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, rest)) = after_open.split_once(']') else {
            return Err(BridgeError::Config(format!(
                "malformed IPv6 authority '{authority}'"
            )));
        };
        if !rest.is_empty() {
            let Some(port_str) = rest.strip_prefix(':') else {
                return Err(BridgeError::Config(format!(
                    "malformed port suffix in authority '{authority}'"
                )));
            };
            let _: u16 = port_str.parse().map_err(|_| {
                BridgeError::Config(format!("invalid port '{port_str}' in ws_url"))
            })?;
        }
        if ipv6.is_empty() {
            return Err(BridgeError::Config("empty IPv6 host in ws_url".to_string()));
        }
        Ok(ipv6)
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        let _: u16 = port_str
            .parse()
            .map_err(|_| BridgeError::Config(format!("invalid port '{port_str}' in ws_url")))?;
        if host.is_empty() {
            return Err(BridgeError::Config("empty host in ws_url".to_string()));
        }
        Ok(host)
    } else {
        Ok(authority)
    }
}

fn ip_matches_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net_ip) = net_str.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };

    match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Observable lifecycle state of [`HaBridgeAdapter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeStatus {
    Idle,
    Connecting,
    Authenticating,
    Syncing,
    Synced {
        sync_count: u64,
        thing_count: usize,
    },
    Reconnecting {
        attempt: u32,
        last_error: String,
    },
    AuthFailed {
        message: String,
    },
    Stopped,
}

#[derive(Debug, Clone)]
struct ThingBinding {
    thing_id: ThingId,
    path: Path,
    ha_id: String,
    domain: HaDomain,
    temperature_unit: Option<TemperatureUnit>,
    supports_brightness: bool,
    base_area: Option<String>,
    base_leaf: String,
}

mod mounts;

#[derive(Debug, Default)]
struct BridgeRegistryState {
    instance_temp_unit: TemperatureUnit,
    areas: HashMap<String, String>,
    devices: BTreeMap<String, HaDeviceItem>,
    registry: HashMap<String, HaRegistryItem>,
    mounts: mounts::Mounts,
}

fn non_empty_str(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

impl HaRegistryItem {
    pub(crate) fn effective_area_id<'a>(
        &'a self,
        devices: &'a BTreeMap<String, HaDeviceItem>,
    ) -> Option<&'a str> {
        non_empty_str(self.area_id.as_deref()).or_else(|| {
            non_empty_str(self.device_id.as_deref())
                .and_then(|id| devices.get(id))
                .and_then(|device| non_empty_str(device.area_id.as_deref()))
        })
    }
}

impl BridgeRegistryState {
    // Both stable keys must still exist and the registry must confirm the reverse
    // move. Otherwise a reused wire id can represent replacement hardware.
    fn swap_wire_ids(&mut self, ha_id: &str, incoming_key: &str) -> bool {
        let Some(old_key) = self.mounts.key_for(ha_id) else {
            return false;
        };
        let Some(incoming) = self.mounts.binding(incoming_key) else {
            return false;
        };
        if old_key == incoming_key
            || !old_key.starts_with("uid:")
            || !incoming_key.starts_with("uid:")
            || stable_ha_key(&incoming.ha_id, self.registry.get(&incoming.ha_id)) != old_key
        {
            return false;
        }

        let old_key = old_key.to_owned();
        let mut incoming = incoming.clone();
        let mut displaced = self.mounts.binding(&old_key).expect("mounted key").clone();

        // put retires an occupied destination. Temporarily vacate the first route
        // inside this synchronous update so both Things keep their pending facts.
        displaced.ha_id.clear();
        while self.mounts.key_for(&displaced.ha_id).is_some() {
            displaced.ha_id.push('_');
        }
        self.mounts
            .put(Some(&old_key), old_key.clone(), displaced.clone());
        displaced.ha_id = std::mem::replace(&mut incoming.ha_id, ha_id.to_owned());
        self.mounts
            .put(Some(incoming_key), incoming_key.to_owned(), incoming);
        self.mounts.put(Some(&old_key), old_key.clone(), displaced);
        true
    }

    fn device_for(&self, ha_id: &str) -> Option<&HaDeviceItem> {
        let reg = self.registry.get(ha_id)?;
        let dev_id = non_empty_str(reg.device_id.as_deref())?;
        self.devices.get(dev_id)
    }

    fn area_for(&self, ha_id: &str) -> Option<&str> {
        let reg = self.registry.get(ha_id)?;
        let area_id = reg.effective_area_id(&self.devices)?;
        // Prefer the human-readable area display name when it yields a non-empty ASCII slug;
        // fall back to `area_id` (which HA keeps ASCII) so non-ASCII area names never collapse
        // into `unassigned`.
        self.areas
            .get(area_id)
            .map(String::as_str)
            .filter(|name| slugify_friendly_name(name).is_some())
            .or(Some(area_id))
    }

    fn resolve_unique_path(
        &self,
        prefix: &Path,
        area_name: Option<&str>,
        base_leaf: &str,
        fallback_ha_id: &str,
        owner_key: &str,
    ) -> Result<Path, BridgeError> {
        let base = build_thing_path_with_leaf(prefix, area_name, base_leaf)?;
        match self.mounts.owner(&base) {
            None => return Ok(base),
            Some(existing_owner) if existing_owner == owner_key => return Ok(base),
            Some(_) => {}
        }
        // Bound the numeric collision search so a hostile remote with many identical friendly
        // names cannot induce quadratic scans; fall back to the sanitized wire identifier.
        for suffix in 2u32..=1_024 {
            let suffixed_leaf = format!("{base_leaf}_{suffix}");
            let candidate = build_thing_path_with_leaf(prefix, area_name, &suffixed_leaf)?;
            match self.mounts.owner(&candidate) {
                None => return Ok(candidate),
                Some(existing_owner) if existing_owner == owner_key => return Ok(candidate),
                Some(_) => {}
            }
        }
        let fallback_leaf = sanitize_path_segment(fallback_ha_id);
        build_thing_path_with_leaf(prefix, area_name, &fallback_leaf)
    }

    fn binding_by_thing(&self, thing_id: ThingId) -> Option<&ThingBinding> {
        self.mounts.by_thing(thing_id)
    }

    fn effective_temp_unit(&self, binding: &ThingBinding) -> TemperatureUnit {
        binding.temperature_unit.unwrap_or(self.instance_temp_unit)
    }
}

struct PendingServiceCall {
    request: Event,
    call: HaServiceCall,
    follow_up: Option<HaServiceCall>,
}

/// Wrath Adapter that bridges an existing Home Assistant instance over `/api/websocket`.
pub struct HaBridgeAdapter {
    config: HaBridgeConfig,
    manifest: AdapterManifest,
    transport: Arc<dyn WsTransport>,
    status_tx: watch::Sender<BridgeStatus>,
    status_rx: watch::Receiver<BridgeStatus>,
    retry_pending_emit: Arc<Notify>,
}

impl HaBridgeAdapter {
    /// Creates a bridge Adapter using the real `tokio-tungstenite` WebSocket transport
    /// (with `rustls` TLS support for `wss://`).
    pub fn new(config: HaBridgeConfig) -> Self {
        Self::with_transport(config, Arc::new(TungsteniteTransport::new()))
    }

    /// Validating constructor that checks `ws_url` against `egress` and validates the manifest
    /// up front before returning.
    pub fn try_new(config: HaBridgeConfig) -> Result<Self, BridgeError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    /// Creates a bridge Adapter using a custom pluggable [`WsTransport`].
    pub fn with_transport(config: HaBridgeConfig, transport: Arc<dyn WsTransport>) -> Self {
        let manifest = Self::build_manifest(&config);
        let (status_tx, status_rx) = watch::channel(BridgeStatus::Idle);
        Self {
            config,
            manifest,
            transport,
            status_tx,
            status_rx,
            retry_pending_emit: Arc::new(Notify::new()),
        }
    }

    /// Validating constructor accepting a custom pluggable [`WsTransport`].
    pub fn try_with_transport(
        config: HaBridgeConfig,
        transport: Arc<dyn WsTransport>,
    ) -> Result<Self, BridgeError> {
        config.validate()?;
        Ok(Self::with_transport(config, transport))
    }

    /// Returns a watch receiver tracking live bridge connection and sync status transitions.
    pub fn status_watcher(&self) -> watch::Receiver<BridgeStatus> {
        self.status_rx.clone()
    }

    /// Signals the running bridge task to immediately re-attempt emitting any queued
    /// `SafetyClass::Critical` Facts (`cover@1` / `lock@1`) whose initial emit waited for
    /// ThingId-pinned grants.
    pub fn retry_pending_emits(&self) {
        self.retry_pending_emit.notify_one();
    }

    /// Idempotently onboards every `SafetyClass::Critical` Thing currently owned by this bridge
    /// adapter by installing ThingId-pinned `Emit` + `Receive` grants (`GrantTarget::Thing`)
    /// with real current timestamps, then immediately flushes queued critical Facts (`cover@1`,
    /// `lock@1`) without needing a policy adapter or waiting for a new HA `state_changed` event.
    ///
    /// External callers (e.g. LLM agents or unpinned clients) remain governed by `wrath-core`'s
    /// fail-closed Critical grant checks. Returns the number of newly installed grants.
    pub fn onboard_critical_things(&self, bus: &EventBus) -> Result<usize, CoreError> {
        let now = Utc::now();
        let existing = bus.grants().list_for_principal(&self.manifest.principal);
        let mut installed = 0usize;

        for rec in bus.paths().list() {
            if rec.owner.as_ref() != Some(&self.manifest.principal) {
                continue;
            }
            let mut critical_schemas: Vec<SchemaName> = Vec::new();
            for schema in rec
                .schemas_emitted
                .iter()
                .chain(rec.schemas_accepted.iter())
            {
                if bus.schemas().safety_class(schema) == SafetyClass::Critical
                    && !critical_schemas.contains(schema)
                {
                    critical_schemas.push(schema.clone());
                }
            }
            for schema in critical_schemas {
                let target = GrantTarget::Thing(rec.thing_id);
                let pattern = SchemaPattern::Exact(schema);
                for action in [BusAction::Emit, BusAction::Receive] {
                    let already_pinned = existing.iter().any(|g| {
                        g.action == action
                            && g.effect == GrantEffect::Allow
                            && !g.is_expired(now)
                            && g.target == target
                            && g.schema == pattern
                    });
                    if !already_pinned {
                        bus.grants().add_grant(Grant::new(
                            self.manifest.principal.clone(),
                            action,
                            target.clone(),
                            pattern.clone(),
                            GrantEffect::Allow,
                            PrincipalId::root(),
                        ))?;
                        installed += 1;
                    }
                }
            }
        }

        self.retry_pending_emits();
        Ok(installed)
    }

    /// Builds the declarative [`AdapterManifest`] for `config`.
    ///
    /// - Uses real current grant timestamps (`Grant::new` -> `monotonic_utc_now()`).
    /// - Declares [`BusAction::RegisterSchema`] on `/system/bus` plus least-privilege
    ///   `Emit`, `Receive`, and `Mount` scoped to `config.owned_prefix` (never `Request`).
    /// - Sets [`PrincipalKind::ExternalUntrusted`] whenever internet egress is declared so
    ///   `wrath-core` enforces untrusted provenance on internet-sourced HA attributes.
    /// - Honestly declares [`SecretMode::DirectLocalOnly`] or [`SecretMode::OpaqueHandle`]
    ///   matching [`SecretToken`].
    pub fn build_manifest(config: &HaBridgeConfig) -> AdapterManifest {
        let prefix_glob = prefix_to_glob(&config.owned_prefix);
        let bus_path = Path::new("/system/bus").expect("static bus path valid");
        let principal_kind = if config.egress.allows_internet() {
            PrincipalKind::ExternalUntrusted
        } else {
            PrincipalKind::Adapter
        };

        let bus_grants = vec![
            Grant::new(
                config.principal.clone(),
                BusAction::RegisterSchema,
                GrantTarget::ExactPath(bus_path),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Emit,
                GrantTarget::PathGlob(prefix_glob.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Receive,
                GrantTarget::PathGlob(prefix_glob.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
            Grant::new(
                config.principal.clone(),
                BusAction::Mount,
                GrantTarget::PathGlob(prefix_glob),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ),
        ];

        AdapterManifest {
            name: "wrath-adapter-ha-bridge".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            principal: config.principal.clone(),
            principal_kind,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: config.owned_prefix.clone(),
            is_policy_adapter: false,
            schemas_emitted: emitted_schema_names(),
            schemas_accepted: accepted_schema_names(),
            bus_grants,
            sandbox: vec![
                SandboxCapability::Egress(config.egress.clone()),
                SandboxCapability::Secret(config.token.secret_mode()),
            ],
        }
    }

    fn set_status(&self, status: BridgeStatus) {
        let _ = self.status_tx.send(status);
    }

    fn domain_allowed(&self, domain: &HaDomain) -> bool {
        match &self.config.domain_filter {
            None => true,
            Some(allowed) => allowed.contains(domain),
        }
    }

    fn is_external_untrusted(&self) -> bool {
        self.config.egress.allows_internet()
    }
}

/// The connection health a bridge status means: working once synced, not working while it
/// reconnects or its sign-in is refused, unchanged in between.
pub fn health_for_status(adapter: &str, status: &BridgeStatus) -> Option<HealthReport> {
    match status {
        BridgeStatus::Synced { .. } => Some(HealthReport::running(adapter)),
        BridgeStatus::Reconnecting { last_error, .. } => {
            Some(HealthReport::disconnected(adapter, last_error))
        }
        BridgeStatus::AuthFailed { message } => Some(HealthReport::disconnected(adapter, message)),
        BridgeStatus::Idle
        | BridgeStatus::Connecting
        | BridgeStatus::Authenticating
        | BridgeStatus::Syncing
        | BridgeStatus::Stopped => None,
    }
}

/// Follows the bridge's status and publishes its connection health when it changes.
fn spawn_health_reporter(
    ctx: AdapterContext,
    adapter: String,
    mut status: watch::Receiver<BridgeStatus>,
    mut shutdown: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut tracker = HealthTracker::new(adapter.clone());
        loop {
            let current = status.borrow_and_update().clone();
            if let Some(report) =
                health_for_status(&adapter, &current).and_then(|report| tracker.record(report))
            {
                publish_health_quietly(&ctx, &report);
            }
            tokio::select! {
                changed = status.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });
}

#[async_trait]
impl Adapter for HaBridgeAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    async fn run(
        &self,
        ctx: AdapterContext,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        // Validate ws_url against declared egress and manifest invariants BEFORE dialing.
        if let Err(err) = self.config.validate() {
            self.set_status(BridgeStatus::Stopped);
            return Err(CoreError::Adapter(err.to_string()));
        }

        register_standard_schemas(&ctx)?;
        spawn_health_reporter(
            ctx.clone(),
            self.manifest.name.clone(),
            self.status_tx.subscribe(),
            shutdown.clone(),
        );

        let prefix_glob = prefix_to_glob(&self.config.owned_prefix);
        let mut registry_state = BridgeRegistryState::default();
        let mut sync_count: u64 = 0;
        let mut reconnect_attempt: u32 = 0;

        loop {
            if *shutdown.borrow() {
                self.set_status(BridgeStatus::Stopped);
                return Ok(());
            }

            // Re-verify ws_url against egress on every dial attempt.
            if let Err(err) =
                validate_ws_url_against_egress(&self.config.ws_url, &self.config.egress)
            {
                self.set_status(BridgeStatus::Stopped);
                return Err(CoreError::Adapter(err.to_string()));
            }

            // NOTE: We intentionally do NOT hold an active Request Handler subscription while
            // disconnected, connecting, authenticating, or syncing. Any request submitted during
            // an outage fails immediately with `RejectionReason::NoRoute` rather than queuing
            // up and executing stale after reconnect!
            self.set_status(BridgeStatus::Connecting);
            let connect_res = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        self.set_status(BridgeStatus::Stopped);
                        return Ok(());
                    }
                    continue;
                }
                res = self.transport.connect(&self.config.ws_url) => res,
            };

            let mut conn = match connect_res {
                Ok(c) => c,
                Err(err) => {
                    let delay = self.config.reconnect.delay_for_attempt(reconnect_attempt);
                    reconnect_attempt = reconnect_attempt.saturating_add(1);
                    warn!(attempt = reconnect_attempt, error = %err, "Home Assistant did not answer; trying again");
                    self.set_status(BridgeStatus::Reconnecting {
                        attempt: reconnect_attempt,
                        last_error: err.to_string(),
                    });
                    if wait_or_shutdown(delay, &mut shutdown).await {
                        self.set_status(BridgeStatus::Stopped);
                        return Ok(());
                    }
                    continue;
                }
            };

            self.set_status(BridgeStatus::Authenticating);
            if let Err(err) = self.config.perform_handshake(&mut *conn, &mut shutdown).await {
                let _ = conn.close().await;
                if matches!(err, BridgeError::AuthRejected(_)) {
                    let message = err.to_string();
                    self.set_status(BridgeStatus::AuthFailed {
                        message: message.clone(),
                    });
                    if !self.config.reconnect.retry_on_auth_failure {
                        return Err(CoreError::Adapter(message));
                    }
                }
                if *shutdown.borrow() {
                    self.set_status(BridgeStatus::Stopped);
                    return Ok(());
                }
                let delay = self.config.reconnect.delay_for_attempt(reconnect_attempt);
                reconnect_attempt = reconnect_attempt.saturating_add(1);
                self.set_status(BridgeStatus::Reconnecting {
                    attempt: reconnect_attempt,
                    last_error: err.to_string(),
                });
                if wait_or_shutdown(delay, &mut shutdown).await {
                    self.set_status(BridgeStatus::Stopped);
                    return Ok(());
                }
                continue;
            }

            // Authenticated! Reset reconnect backoff and message id counter for this connection.
            reconnect_attempt = 0;
            let mut next_id: u64 = 1;
            let mut in_flight: HashMap<u64, PendingServiceCall> = HashMap::new();

            self.set_status(BridgeStatus::Syncing);
            let sub_id = match self
                .perform_initial_sync(
                    &mut *conn,
                    &ctx,
                    &mut registry_state,
                    &mut next_id,
                    &mut shutdown,
                )
                .await
            {
                Ok(id) => id,
                Err(err) => {
                    let _ = conn.close().await;
                    if *shutdown.borrow() {
                        self.set_status(BridgeStatus::Stopped);
                        return Ok(());
                    }
                    let delay = self.config.reconnect.delay_for_attempt(reconnect_attempt);
                    reconnect_attempt = reconnect_attempt.saturating_add(1);
                    warn!(error = %err, "ha bridge initial sync failed");
                    self.set_status(BridgeStatus::Reconnecting {
                        attempt: reconnect_attempt,
                        last_error: err.to_string(),
                    });
                    if wait_or_shutdown(delay, &mut shutdown).await {
                        self.set_status(BridgeStatus::Stopped);
                        return Ok(());
                    }
                    continue;
                }
            };

            // Only attach the Request Handler Route AFTER initial sync has completed.
            let req_sub = ctx.subscribe(
                RouteFilter::new(GrantTarget::PathGlob(prefix_glob.clone()), SchemaPattern::Any)
                    .with_retained(false),
                DeliveryClass::Reliable { capacity: 256 },
            );

            sync_count = sync_count.saturating_add(1);
            let thing_count = registry_state.mounts.len();
            info!(
                sync_count,
                thing_count,
                subscription_id = sub_id,
                "ha bridge synchronized"
            );
            self.set_status(BridgeStatus::Synced {
                sync_count,
                thing_count,
            });

            let mut keepalive_timer = self.config.keepalive_interval.map(|dur| {
                let mut interval = tokio::time::interval(dur.max(Duration::from_millis(10)));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval
            });
            // Skip immediate initial tick on interval creation.
            if let Some(ref mut timer) = keepalive_timer {
                timer.tick().await;
            }
            let mut pending_ping: Option<(u64, tokio::time::Instant)> = None;

            // Live streaming + keepalive + outbound Request handling loop.
            self.flush_pending_critical_facts(&ctx, &mut registry_state);
            let disconnect_reason: Option<String> = loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            drain_and_reject_queued(&ctx, &req_sub, "bridge_shutting_down", "ha bridge shutting down");
                            drop(req_sub);
                            fail_all_in_flight(&ctx, &mut in_flight, "bridge_shutting_down", "ha bridge shutting down");
                            let _ = conn.close().await;
                            self.set_status(BridgeStatus::Stopped);
                            return Ok(());
                        }
                    }
                    _ = self.retry_pending_emit.notified() => {
                        self.flush_pending_critical_facts(&ctx, &mut registry_state);
                    }
                    _ = async {
                        if let Some(ref mut timer) = keepalive_timer {
                            timer.tick().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        if let Some((ping_id, sent_at)) = pending_ping {
                            if sent_at.elapsed() >= self.config.pong_timeout {
                                break Some(format!("keepalive pong timed out for ping id={ping_id}"));
                            }
                        } else {
                            let ping_id = alloc_id(&mut next_id);
                            if let Err(err) = send_message(&mut *conn, &HaClientMessage::Ping { id: ping_id }).await {
                                break Some(format!("keepalive ping send failed: {err}"));
                            }
                            pending_ping = Some((ping_id, tokio::time::Instant::now()));
                        }
                    }
                    incoming = conn.recv_text() => {
                        match incoming {
                            Ok(Some(text)) => {
                                if let Some(pending) = self.handle_server_frame(
                                    &text,
                                    &ctx,
                                    &mut registry_state,
                                    &mut in_flight,
                                    &mut pending_ping,
                                    sub_id,
                                ) {
                                    if let Err(err) = send_service(
                                        &mut *conn, &ctx, &mut in_flight, &mut next_id, pending,
                                    ).await {
                                        break Some(err.to_string());
                                    }
                                }
                            }
                            Ok(None) => {
                                break Some("remote closed websocket".to_string());
                            }
                            Err(err) => {
                                break Some(err.to_string());
                            }
                        }
                    }
                    maybe_delivery = req_sub.recv() => {
                        let Some(delivery) = maybe_delivery else {
                            fail_all_in_flight(&ctx, &mut in_flight, "route_closed", "route subscription closed");
                            let _ = conn.close().await;
                            self.set_status(BridgeStatus::Stopped);
                            return Ok(());
                        };
                        let event = delivery.event;
                        if matches!(event.kind, EventKind::Request { .. }) {
                            if let Err(err) = self
                                .handle_wrath_request(
                                    &mut *conn,
                                    &ctx,
                                    &registry_state,
                                    &mut in_flight,
                                    &mut next_id,
                                    event,
                                )
                                .await
                            {
                                if let Some(ack) = delivery.ack {
                                    ack.ack();
                                }
                                break Some(err.to_string());
                            }
                        }
                        if let Some(ack) = delivery.ack {
                            ack.ack();
                        }
                    }
                }
            };

            // Disconnected: immediately reject queued & in-flight calls and drop req_sub so
            // no new requests buffer during the reconnect window!
            if let Some(reason) = disconnect_reason {
                let err_msg = format!("ha disconnected: {reason}");
                drain_and_reject_queued(&ctx, &req_sub, "bridge_disconnected", &err_msg);
                drop(req_sub);
                fail_all_in_flight(&ctx, &mut in_flight, "bridge_disconnected", &err_msg);
                let _ = conn.close().await;
                let delay = self.config.reconnect.delay_for_attempt(reconnect_attempt);
                reconnect_attempt = reconnect_attempt.saturating_add(1);
                warn!(attempt = reconnect_attempt, reason = %reason, "ha bridge disconnected; reconnecting");
                self.set_status(BridgeStatus::Reconnecting {
                    attempt: reconnect_attempt,
                    last_error: reason,
                });
                if wait_or_shutdown(delay, &mut shutdown).await {
                    self.set_status(BridgeStatus::Stopped);
                    return Ok(());
                }
            }
        }
    }
}

/// One point-in-time view of HA. An unavailable registry is distinct from an empty one.
#[derive(Default)]
pub struct HaSnapshot {
    pub(crate) registry: RegistryFetch,
    pub states: Vec<HaStateObject>,
}

pub(crate) struct RegistrySet {
    pub(crate) areas: Vec<HaAreaRecord>,
    pub(crate) devices: Vec<HaDeviceItem>,
    pub(crate) entities: Vec<HaRegistryItem>,
}

#[derive(Default)]
pub(crate) enum RegistryFetch {
    Complete {
        config: Option<HaConfigRecord>,
        registry: RegistrySet,
    },
    // No subset of the joined tables is safe to install independently.
    Partial {
        config: HaConfigRecord,
    },
    #[default]
    Failed,
}

struct SnapshotReply {
    config: Option<HaConfigRecord>,
    areas: Option<Vec<HaAreaRecord>>,
    devices: Option<Vec<HaDeviceItem>>,
    entities: Option<Vec<HaRegistryItem>>,
    states: Value,
}

impl TryFrom<SnapshotReply> for HaSnapshot {
    type Error = BridgeError;
    fn try_from(reply: SnapshotReply) -> Result<Self, Self::Error> {
        let registry = match (reply.areas, reply.devices, reply.entities) {
            (Some(areas), Some(devices), Some(entities)) => RegistryFetch::Complete {
                config: reply.config,
                registry: RegistrySet {
                    areas,
                    devices,
                    entities,
                },
            },
            _ => match reply.config {
                Some(config) => RegistryFetch::Partial { config },
                None => RegistryFetch::Failed,
            },
        };
        Ok(Self {
            registry,
            states: serde_json::from_value(reply.states)?,
        })
    }
}

impl BridgeRegistryState {
    fn apply_registry(&mut self, fetch: RegistryFetch) -> Result<(), BridgeError> {
        let (config, registry) = match fetch {
            RegistryFetch::Complete { config, registry } => (config, Some(registry)),
            RegistryFetch::Partial { config } => (Some(config), None),
            RegistryFetch::Failed => (None, None),
        };
        self.instance_temp_unit = config
            .and_then(|c| c.unit_system)
            .and_then(|u| u.temperature)
            .as_deref()
            .and_then(TemperatureUnit::parse)
            .ok_or_else(|| {
                BridgeError::Protocol(
                    "Home Assistant did not supply a supported temperature unit".into(),
                )
            })?;
        if let Some(RegistrySet {
            areas,
            devices,
            entities,
        }) = registry
        {
            self.areas = areas.into_iter().map(|a| (a.area_id, a.name)).collect();
            self.devices = devices.into_iter().map(|d| (d.id.clone(), d)).collect();
            self.registry = entities.into_iter().map(|e| (e.ha_id.clone(), e)).collect();
        }
        Ok(())
    }
}

/// Read the initial snapshot and disconnect before the live subscription or request loop.
/// The inspector always uses the bridge's local-only policy.
pub async fn read_local_snapshot(
    ws_url: &str,
    token: SecretToken,
) -> Result<HaSnapshot, BridgeError> {
    let config = HaBridgeConfig::new(ws_url, token);
    validate_ws_url_against_egress(ws_url, &config.egress)?;
    tokio::time::timeout(config.sync_timeout * 7, async {
        let mut conn = TungsteniteTransport.connect(ws_url).await?;
        let (_keep_alive, mut shutdown) = watch::channel(false);
        config.perform_handshake(&mut *conn, &mut shutdown).await?;
        let mut next_id = 1;
        let snapshot = config
            .read_snapshot(&mut *conn, &mut next_id, &mut shutdown, &mut Vec::new())
            .await?;
        conn.close().await?;
        Ok(snapshot)
    })
    .await
    .map_err(|_| BridgeError::Transport("Home Assistant timed out".into()))?
}

impl HaBridgeConfig {
    async fn perform_handshake(
        &self,
        conn: &mut dyn WsConnection,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<(), BridgeError> {
        let first = recv_message_with_timeout(conn, self.sync_timeout, shutdown).await?;
        match first {
            HaServerMessage::AuthRequired { ha_version } => {
                debug!(?ha_version, "received ha auth_required");
            }
            other => {
                return Err(BridgeError::Protocol(format!(
                    "expected auth_required, received {other:?}"
                )));
            }
        }

        let access_token = self.token.resolve()?;
        send_message(conn, &HaClientMessage::Auth { access_token }).await?;

        let second = recv_message_with_timeout(conn, self.sync_timeout, shutdown).await?;
        match second {
            HaServerMessage::AuthOk { ha_version } => {
                debug!(?ha_version, "ha websocket authentication succeeded");
                Ok(())
            }
            HaServerMessage::AuthInvalid { message } => Err(BridgeError::AuthRejected(message)),
            other => Err(BridgeError::Protocol(format!(
                "expected auth_ok or auth_invalid, received {other:?}"
            ))),
        }
    }

    async fn read_snapshot(
        &self,
        conn: &mut dyn WsConnection,
        next_id: &mut u64,
        shutdown: &mut watch::Receiver<bool>,
        events: &mut Vec<HaServerMessage>,
    ) -> Result<HaSnapshot, BridgeError> {
        let mut read = SnapshotReader {
            events,
            conn,
            next_id,
            shutdown,
            timeout: self.sync_timeout,
        };
        let config = read
            .request(|id| HaClientMessage::GetConfig { id })
            .await?
            .map_err(|err| BridgeError::ServiceRejected {
                code: err.code,
                message: err.message,
            })?
            .map(serde_json::from_value::<HaConfigRecord>)
            .transpose()?;
        let areas = read
            .optional(|id| HaClientMessage::AreaRegistryList { id })
            .await?;
        let devices = read
            .optional(|id| HaClientMessage::DeviceRegistryList { id })
            .await?;
        let entities = read
            .optional(|id| HaClientMessage::RegistryList { id })
            .await?;
        let states = read
            .request(|id| HaClientMessage::GetStates { id })
            .await?
            .map_err(|err| BridgeError::ServiceRejected {
                code: err.code,
                message: err.message,
            })?
            .ok_or_else(|| BridgeError::Protocol("Missing state list".into()))?;
        HaSnapshot::try_from(SnapshotReply {
            config,
            areas,
            devices,
            entities,
            states,
        })
    }
}

struct SnapshotReader<'a> {
    events: &'a mut Vec<HaServerMessage>,
    conn: &'a mut dyn WsConnection,
    next_id: &'a mut u64,
    shutdown: &'a mut watch::Receiver<bool>,
    timeout: Duration,
}

impl SnapshotReader<'_> {
    async fn request(
        &mut self,
        command: impl FnOnce(u64) -> HaClientMessage,
    ) -> Result<Result<Option<Value>, HaApiError>, BridgeError> {
        let id = alloc_id(self.next_id);
        send_message(self.conn, &command(id)).await?;
        await_result_for(self.conn, id, self.timeout, self.shutdown, self.events).await
    }

    async fn optional<T: serde::de::DeserializeOwned>(
        &mut self,
        command: impl FnOnce(u64) -> HaClientMessage,
    ) -> Result<Option<T>, BridgeError> {
        match self.request(command).await? {
            Ok(Some(value)) => match serde_json::from_value(value) {
                Ok(parsed) => Ok(Some(parsed)),
                Err(err) => {
                    warn!(error = %err, "Could not read a Home Assistant registry or setting");
                    Ok(None)
                }
            },
            Ok(None) => Ok(None),
            Err(err) => {
                debug!(code = %err.code, "Home Assistant registry or setting unavailable");
                Ok(None)
            }
        }
    }
}

impl HaBridgeAdapter {
    async fn perform_initial_sync(
        &self,
        conn: &mut dyn WsConnection,
        ctx: &AdapterContext,
        state: &mut BridgeRegistryState,
        next_id: &mut u64,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<u64, BridgeError> {
        let mut events = Vec::new();
        let sub_req_id = alloc_id(next_id);
        send_message(
            conn,
            &HaClientMessage::SubscribeEvents {
                id: sub_req_id,
                event_type: Some("state_changed".into()),
            },
        )
        .await?;
        await_result_for(
            conn,
            sub_req_id,
            self.config.sync_timeout,
            shutdown,
            &mut events,
        )
        .await?
        .map_err(|err| BridgeError::ServiceRejected {
            code: err.code,
            message: err.message,
        })?;
        let snapshot = self
            .config
            .read_snapshot(conn, next_id, shutdown, &mut events)
            .await?;
        state.apply_registry(snapshot.registry)?;
        let mut snapshots = snapshot.states;
        // Sort deterministically by stable key (pinned to immutable unique_id when present)
        // with wire identifier as tie-breaker so collision suffixes stay order-stable across
        // restarts and entity_id renames.
        snapshots.sort_by(|a, b| {
            let ka = stable_ha_key(&a.ha_id, state.registry.get(&a.ha_id));
            let kb = stable_ha_key(&b.ha_id, state.registry.get(&b.ha_id));
            ka.cmp(&kb).then_with(|| a.ha_id.cmp(&b.ha_id))
        });
        for snapshot in &snapshots {
            self.reconcile_and_emit_state(ctx, state, snapshot);
        }

        for message in events {
            if let HaServerMessage::Event { id, event } = message {
                if id == sub_req_id && event.event_type == "state_changed" {
                    self.apply_change(ctx, state, event.data);
                }
            }
        }
        Ok(sub_req_id)
    }

    fn apply_change(&self, ctx: &AdapterContext, state: &mut BridgeRegistryState, data: Value) {
        // Only an explicit null deletes a Thing. A malformed frame must not remove it.
        if data.get("new_state").is_none() {
            return;
        }
        let Ok(change) = serde_json::from_value::<HaStateChangedData>(data) else {
            warn!("Home Assistant sent an invalid change");
            return;
        };
        if let Some(new_state) = change.new_state {
            self.reconcile_and_emit_state(ctx, state, &new_state);
            return;
        }
        self.retire(ctx, state, &change.ha_id);
    }
    fn retire(&self, ctx: &AdapterContext, state: &mut BridgeRegistryState, ha_id: &str) {
        let Some(binding) = state.mounts.retire(ha_id) else {
            return;
        };
        let _ = ctx.emit(Event::fact(
            binding.thing_id,
            binding.path.clone(),
            wrath_adapter_sdk::schemas::availability(),
            json!({"status":"down"}),
            ctx.principal().clone(),
            self.manifest.principal_kind.origin(),
        ));
        if let Err(err) = ctx.replace_hardware(&binding.path) {
            warn!(%err, "Could not rotate removed device identity");
        }
        if let Err(err) = ctx.unmount_owned(&binding.path) {
            warn!(%err, "Could not unmount a removed device");
        }
    }

    fn reconcile_and_emit_state(
        &self,
        ctx: &AdapterContext,
        state: &mut BridgeRegistryState,
        snapshot: &HaStateObject,
    ) {
        let domain_raw = snapshot.domain().unwrap_or("unknown");
        let domain = HaDomain::parse(domain_raw);
        if !self.domain_allowed(&domain) {
            return;
        }

        let canonical_key = stable_ha_key(&snapshot.ha_id, state.registry.get(&snapshot.ha_id));
        let observed_temp_unit = detect_state_temperature_unit(snapshot);

        // A new stable identity on a reused wire id is different hardware.
        if state.mounts.key_for(&snapshot.ha_id).is_some_and(|old| {
            old != canonical_key
                && canonical_key.starts_with("uid:")
                && (old.starts_with("uid:") || state.mounts.binding(&canonical_key).is_some())
        }) && !state.swap_wire_ids(&snapshot.ha_id, &canonical_key)
        {
            self.retire(ctx, state, &snapshot.ha_id);
        }
        let resolved_key = state.mounts.resolve(&snapshot.ha_id, &canonical_key);

        let owner_key = resolved_key.as_deref().unwrap_or(canonical_key.as_str());
        let reg_item = state.registry.get(&snapshot.ha_id);
        let device_item = state.device_for(&snapshot.ha_id);
        let area_name = state.area_for(&snapshot.ha_id).map(str::to_owned);

        // Filter out hidden/diagnostic/config entities, internal HA meta domains, and
        // unassigned non-controllable sensors at the source before mounting any Thing.
        if resolved_key.is_none()
            && !should_bridge_entity(
                domain_raw,
                reg_item,
                area_name.as_deref(),
                self.config.include_diagnostics,
                self.config.include_meta_domains,
            )
        {
            return;
        }

        let base_leaf = resolve_leaf_segment(snapshot, reg_item, device_item);
        let supports_brightness = domain == HaDomain::Light && light_supports_brightness(snapshot);

        // If an existing binding's (area, base_leaf) did not change, keep its already-assigned
        // path in O(1) without re-walking collision suffixes and without silently promoting a
        // `_2` Thing into a vacated base path owned by another device.
        let desired_path = if let Some(active_key) = resolved_key.as_deref() {
            let existing = state
                .mounts
                .binding(active_key)
                .expect("resolved key must exist");
            if existing.base_area == area_name && existing.base_leaf == base_leaf {
                existing.path.clone()
            } else {
                let Ok(path) = state.resolve_unique_path(
                    &self.config.owned_prefix,
                    area_name.as_deref(),
                    &base_leaf,
                    &snapshot.ha_id,
                    owner_key,
                ) else {
                    warn!(ha_id = %snapshot.ha_id, "failed to construct valid Wrath Path");
                    return;
                };
                path
            }
        } else {
            let Ok(path) = state.resolve_unique_path(
                &self.config.owned_prefix,
                area_name.as_deref(),
                &base_leaf,
                &snapshot.ha_id,
                owner_key,
            ) else {
                warn!(ha_id = %snapshot.ha_id, "failed to construct valid Wrath Path");
                return;
            };
            path
        };

        let binding = if let Some(active_key) = resolved_key {
            let mut existing = state
                .mounts
                .binding(&active_key)
                .expect("resolved key must exist")
                .clone();
            let old_path = existing.path.clone();
            existing.temperature_unit = observed_temp_unit;
            existing.supports_brightness = supports_brightness;

            if old_path != desired_path {
                match ctx.rename_path(&old_path, desired_path.clone()) {
                    Ok(_) => {
                        existing.path = desired_path;
                        existing.base_area = area_name;
                        existing.base_leaf = base_leaf;
                    }
                    Err(err) => {
                        warn!(
                            from = %old_path,
                            to = %desired_path,
                            error = %err,
                            "Could not move a Home Assistant device to its new place; keeping the old one"
                        );
                    }
                }
            }
            existing.ha_id = snapshot.ha_id.clone();
            // Promote fallback identities once the registry becomes available.
            let key = if canonical_key.starts_with("uid:") {
                canonical_key
            } else {
                active_key.clone()
            };
            state.mounts.put(Some(&active_key), key, existing.clone());
            existing
        } else {
            let (mut emitted, accepted) = schemas_for_state(snapshot);
            emitted.push(wrath_adapter_sdk::schemas::availability());
            let thing_id = match ctx.register_thing(desired_path.clone(), emitted, accepted) {
                Ok(id) => id,
                Err(err) => {
                    warn!(
                        path = %desired_path,
                        error = %err,
                        "Could not add a Home Assistant device to the hub"
                    );
                    return;
                }
            };
            let created = ThingBinding {
                thing_id,
                path: desired_path.clone(),
                ha_id: snapshot.ha_id.clone(),
                domain,
                temperature_unit: observed_temp_unit,
                supports_brightness,
                base_area: area_name,
                base_leaf,
            };
            state.mounts.put(None, canonical_key, created.clone());
            created
        };

        let origin = self.manifest.principal_kind.origin();
        let facts = project_ha_state_with_context(
            snapshot,
            state.effective_temp_unit(&binding),
            self.is_external_untrusted(),
        );
        for fact in facts {
            let fact_schema = fact.schema;
            let is_critical = fact_schema == schema_cover() || fact_schema == schema_lock();
            let event = Event::fact(
                binding.thing_id,
                binding.path.clone(),
                fact_schema.clone(),
                fact.payload,
                ctx.principal().clone(),
                origin,
            );
            match ctx.emit(event.clone()) {
                Ok(_) => {
                    state.mounts.delivered(&event);
                }
                Err(CoreError::Denied(msg)) if is_critical => {
                    debug!(
                        path = %binding.path,
                        schema = %fact_schema,
                        error = %msg,
                        "queued SafetyClass::Critical Fact pending ThingId-pinned onboarding"
                    );
                    state.mounts.defer(event);
                }
                Err(err) => {
                    warn!(
                        path = %binding.path,
                        error = %err,
                        "Could not publish a Home Assistant device's change"
                    );
                }
            }
        }
    }

    fn flush_pending_critical_facts(&self, ctx: &AdapterContext, state: &mut BridgeRegistryState) {
        let origin = self.manifest.principal_kind.origin();
        state.mounts.retry(|binding, pending| {
            let fresh = Event::fact(
                binding.thing_id,
                binding.path.clone(),
                pending.schema.clone(),
                pending.payload.clone(),
                ctx.principal().clone(),
                origin,
            );
            match ctx.emit(fresh) {
                Ok(_) => true,
                Err(err) => {
                    debug!(
                        thing_id = %binding.thing_id,
                        schema = %pending.schema,
                        error = %err,
                        "pending critical fact still awaiting pinned grant"
                    );
                    false
                }
            }
        });
    }

    fn handle_server_frame(
        &self,
        raw: &str,
        ctx: &AdapterContext,
        state: &mut BridgeRegistryState,
        in_flight: &mut HashMap<u64, PendingServiceCall>,
        pending_ping: &mut Option<(u64, tokio::time::Instant)>,
        subscription_id: u64,
    ) -> Option<PendingServiceCall> {
        let msg: HaServerMessage = match serde_json::from_str(raw) {
            Ok(m) => m,
            Err(err) => {
                warn!(error = %err, "ignoring malformed HA websocket frame");
                return None;
            }
        };

        match msg {
            HaServerMessage::Event { id, event } => {
                if id == subscription_id && event.event_type == "state_changed" {
                    self.apply_change(ctx, state, event.data);
                }
            }
            HaServerMessage::Result {
                id,
                success,
                result,
                error,
            } => {
                if let Some(mut pending) = in_flight.remove(&id) {
                    if success {
                        if let Some(next) = pending.follow_up.take() {
                            if is_request_expired(&pending.request, Utc::now())
                                || state
                                    .binding_by_thing(pending.request.thing_id)
                                    .is_none_or(|binding| binding.ha_id != next.target_ha_id)
                            {
                                emit_error_response(
                                    ctx,
                                    &pending.request,
                                    "stale_request",
                                    "The cover request expired or its target changed",
                                );
                                return None;
                            }
                            pending.call = next;
                            return Some(pending);
                        }
                        let payload = service_confirmation_payload(
                            &pending.call,
                            &pending.request.payload,
                            result.as_ref(),
                        );
                        let response = Event::response_to(
                            &pending.request,
                            schema_ha_confirmation(),
                            payload,
                            ctx.principal().clone(),
                            self.manifest.principal_kind.origin(),
                        );
                        if let Err(err) = ctx.emit(response) {
                            warn!(error = %err, "Could not confirm a Home Assistant command");
                        }
                    } else {
                        let api_err = error.unwrap_or(HaApiError {
                            code: "unknown_error".to_string(),
                            message: "home assistant service call failed".to_string(),
                        });
                        emit_error_response(
                            ctx,
                            &pending.request,
                            &api_err.code,
                            &api_err.message,
                        );
                    }
                }
            }
            HaServerMessage::Pong { id } => {
                if pending_ping.is_some_and(|(pid, _)| pid == id) {
                    *pending_ping = None;
                }
            }
            HaServerMessage::AuthRequired { .. }
            | HaServerMessage::AuthOk { .. }
            | HaServerMessage::AuthInvalid { .. } => {}
        }
        None
    }

    async fn handle_wrath_request(
        &self,
        conn: &mut dyn WsConnection,
        ctx: &AdapterContext,
        state: &BridgeRegistryState,
        in_flight: &mut HashMap<u64, PendingServiceCall>,
        next_id: &mut u64,
        request: Event,
    ) -> Result<(), BridgeError> {
        // Guard against stale command execution: NEVER send an already-expired request to HA.
        if is_request_expired(&request, Utc::now()) {
            emit_error_response(
                ctx,
                &request,
                "request_expired",
                "request deadline elapsed before Home Assistant dispatch",
            );
            return Ok(());
        }

        let Some(binding) = state.binding_by_thing(request.thing_id) else {
            emit_error_response(
                ctx,
                &request,
                "unknown_thing",
                &format!(
                    "no bridged Home Assistant Thing registered for {}",
                    request.thing_id
                ),
            );
            return Ok(());
        };

        if binding.domain == HaDomain::Light
            && request.schema == schema_brightness()
            && !binding.supports_brightness
        {
            emit_error_response(
                ctx,
                &request,
                "unsupported_projection",
                &format!(
                    "light '{}' is on/off-only and does not support brightness@1",
                    binding.ha_id
                ),
            );
            return Ok(());
        }

        let target_unit = state.effective_temp_unit(binding);
        let translate = |payload: &Value| {
            translate_request_to_service_with_unit(
                &binding.ha_id,
                &binding.domain,
                &request.schema,
                payload,
                target_unit,
            )
        };
        // Validate both movements before starting either, then wait for each HA acknowledgement.
        let plan = if binding.domain == HaDomain::Cover
            && request.payload.get("position").is_some()
            && request.payload.get("tilt").is_some()
            && request.payload.get("action").is_none()
        {
            translate(&json!({"position":request.payload["position"]})).and_then(|position| {
                translate(&json!({"tilt":request.payload["tilt"]}))
                    .map(|tilt| (position, Some(tilt)))
            })
        } else {
            translate(&request.payload).map(|call| (call, None))
        };
        let (call, follow_up) = match plan {
            Ok(plan) => plan,
            Err(err) => {
                emit_error_response(ctx, &request, "unsupported_projection", &err.to_string());
                return Ok(());
            }
        };
        send_service(
            conn,
            ctx,
            in_flight,
            next_id,
            PendingServiceCall {
                request,
                call,
                follow_up,
            },
        )
        .await
    }
}

async fn send_service(
    conn: &mut dyn WsConnection,
    ctx: &AdapterContext,
    in_flight: &mut HashMap<u64, PendingServiceCall>,
    next_id: &mut u64,
    pending: PendingServiceCall,
) -> Result<(), BridgeError> {
    let call = &pending.call;
    let msg_id = alloc_id(next_id);
    let wire_msg = HaClientMessage::CallService {
        id: msg_id,
        domain: call.domain.clone(),
        service: call.service.clone(),
        service_data: call.service_data.clone(),
        target: Some(HaServiceTarget {
            ha_id: call.target_ha_id.clone(),
        }),
    };

    if let Err(err) = send_message(conn, &wire_msg).await {
        emit_error_response(
            ctx,
            &pending.request,
            "transport_send_failed",
            &format!("failed to send call_service over websocket: {err}"),
        );
        return Err(err);
    }

    in_flight.insert(msg_id, pending);
    Ok(())
}

/// Returns `true` if a `Request` event's `timestamp + deadline_ms` has already elapsed at `now`.
pub fn is_request_expired(request: &Event, now: DateTime<Utc>) -> bool {
    match request.kind {
        EventKind::Request { deadline_ms, .. } => {
            let Some(delta) = chrono::Duration::try_milliseconds(deadline_ms as i64) else {
                return false;
            };
            let Some(expires_at) = request.timestamp.checked_add_signed(delta) else {
                return false;
            };
            now >= expires_at
        }
        _ => false,
    }
}

fn alloc_id(next_id: &mut u64) -> u64 {
    let id = *next_id;
    *next_id = next_id.saturating_add(1);
    id
}

fn prefix_to_glob(prefix: &Path) -> PathGlob {
    let raw = if prefix.as_str() == "/" {
        "/**".to_string()
    } else {
        format!("{}/**", prefix.as_str())
    };
    PathGlob::new(raw).expect("valid owned_prefix produces valid PathGlob")
}

async fn send_message(
    conn: &mut dyn WsConnection,
    msg: &HaClientMessage,
) -> Result<(), BridgeError> {
    let text = serde_json::to_string(msg)?;
    conn.send_text(text).await
}

async fn recv_message_with_timeout(
    conn: &mut dyn WsConnection,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<HaServerMessage, BridgeError> {
    let raw = tokio::select! {
        _ = shutdown.changed() => {
            return Err(BridgeError::Disconnected("shutdown signaled".to_string()));
        }
        res = tokio::time::timeout(timeout, conn.recv_text()) => {
            match res {
                Ok(Ok(Some(text))) => text,
                Ok(Ok(None)) => return Err(BridgeError::Disconnected("eof before response".to_string())),
                Ok(Err(err)) => return Err(err),
                Err(_) => return Err(BridgeError::Transport("timed out waiting for ha frame".to_string())),
            }
        }
    };
    serde_json::from_str(&raw).map_err(BridgeError::from)
}

async fn await_result_for(
    conn: &mut dyn WsConnection,
    expected_id: u64,
    timeout: Duration,
    shutdown: &mut watch::Receiver<bool>,
    events: &mut Vec<HaServerMessage>,
) -> Result<Result<Option<Value>, HaApiError>, BridgeError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(BridgeError::Transport(format!(
                "timed out waiting for ha result id={expected_id}"
            )));
        }
        let msg = recv_message_with_timeout(conn, remaining, shutdown).await?;
        match msg {
            HaServerMessage::Result {
                id,
                success,
                result,
                error,
            } if id == expected_id => {
                if success {
                    return Ok(Ok(result));
                }
                return Ok(Err(error.unwrap_or(HaApiError {
                    code: "unknown_error".to_string(),
                    message: "ha command returned success=false".to_string(),
                })));
            }
            event @ HaServerMessage::Event { .. } => {
                if events.len() >= 4096 {
                    return Err(BridgeError::Protocol(
                        "Too many state changes during sync".into(),
                    ));
                }
                events.push(event);
            }
            HaServerMessage::Pong { .. } => continue,
            other => {
                debug!(?other, expected_id, "ignoring unexpected frame during sync");
            }
        }
    }
}

async fn wait_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        _ = shutdown.changed() => *shutdown.borrow(),
        _ = tokio::time::sleep(delay) => *shutdown.borrow(),
    }
}

fn drain_and_reject_queued(
    ctx: &AdapterContext,
    req_sub: &Subscription,
    code: &str,
    message: &str,
) {
    while let Some(delivery) = req_sub.try_recv() {
        if matches!(delivery.event.kind, EventKind::Request { .. }) {
            emit_error_response(ctx, &delivery.event, code, message);
        }
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
    }
}

fn fail_all_in_flight(
    ctx: &AdapterContext,
    in_flight: &mut HashMap<u64, PendingServiceCall>,
    code: &str,
    message: &str,
) {
    for (_, pending) in in_flight.drain() {
        emit_error_response(ctx, &pending.request, code, message);
    }
}

fn emit_error_response(ctx: &AdapterContext, request: &Event, code: &str, message: &str) {
    let Some(correlation_id) = request.correlation_id() else {
        return;
    };
    let payload = json!({
        "ok": false,
        "rejected": true,
        "correlation_id": correlation_id,
        "code": code,
        "message": message,
    });
    let response = Event::response_to(
        request,
        schema_ha_error(),
        payload,
        ctx.principal().clone(),
        Origin::Adapter,
    );
    if let Err(err) = ctx.emit(response) {
        warn!(error = %err, "Could not report a failed Home Assistant command");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wrath_adapter_sdk::wrath_core::ThingId;

    #[test]
    fn swapping_wire_ids_keeps_both_stable_mounts_and_pending_facts() {
        let mut state = BridgeRegistryState::default();
        let first = ThingId::mint();
        let second = ThingId::mint();
        for (id, uid, next_uid) in [(first, "a", "b"), (second, "b", "a")] {
            let ha_id = format!("lock.{uid}");
            let path = Path::new(format!("/test/{uid}")).unwrap();
            state.mounts.put(
                None,
                format!("uid:lock:{uid}"),
                ThingBinding {
                    thing_id: id,
                    path: path.clone(),
                    ha_id: ha_id.clone(),
                    domain: HaDomain::Lock,
                    temperature_unit: None,
                    supports_brightness: false,
                    base_area: None,
                    base_leaf: uid.into(),
                },
            );
            state.mounts.defer(Event::fact(
                id,
                path,
                schema_lock(),
                json!({}),
                PrincipalId::root(),
                Origin::Adapter,
            ));
            state.registry.insert(
                ha_id.clone(),
                HaRegistryItem {
                    ha_id,
                    unique_id: Some(next_uid.into()),
                    ..HaRegistryItem::default()
                },
            );
        }

        // A one-sided move must still take the hardware replacement path.
        let peer = state.registry.remove("lock.a").unwrap();
        assert!(!state.swap_wire_ids("lock.b", "uid:lock:a"));
        state.registry.insert("lock.a".into(), peer);
        assert!(state.swap_wire_ids("lock.b", "uid:lock:a"));
        assert_eq!(state.mounts.key_for("lock.a"), Some("uid:lock:b"));
        assert_eq!(state.mounts.key_for("lock.b"), Some("uid:lock:a"));
        assert_eq!(state.binding_by_thing(first).unwrap().ha_id, "lock.b");
        assert_eq!(state.binding_by_thing(second).unwrap().ha_id, "lock.a");
        let mut retried = 0;
        state.mounts.retry(|binding, event| {
            assert_eq!(binding.thing_id, event.thing_id);
            assert_eq!(binding.path, event.path);
            retried += 1;
            true
        });
        assert_eq!(retried, 2);
    }

    #[test]
    fn partial_registry_keeps_the_previous_join_and_missing_config_is_an_error() {
        let mut state = BridgeRegistryState::default();
        state.areas.insert("old".into(), "Old".into());
        let reply = SnapshotReply {
            config: Some(serde_json::from_value(json!({
                "unit_system": {"temperature": "°C"}
            })).unwrap()),
            areas: Some(vec![]),
            devices: None,
            entities: Some(vec![]),
            states: json!([]),
        };
        let snapshot = HaSnapshot::try_from(reply).unwrap();
        state.apply_registry(snapshot.registry).unwrap();
        assert!(state.areas.contains_key("old"));
        assert!(state.apply_registry(RegistryFetch::Failed).is_err());
        assert!(state.areas.contains_key("old"));
    }

    #[test]
    fn reconnect_policy_exponential_backoff_caps_at_max_delay() {
        let policy = ReconnectPolicy {
            initial_delay: Duration::from_millis(50),
            max_delay: Duration::from_millis(300),
            multiplier: 2.0,
            retry_on_auth_failure: false,
        };
        assert_eq!(policy.delay_for_attempt(0), Duration::from_millis(50));
        assert_eq!(policy.delay_for_attempt(1), Duration::from_millis(100));
        assert_eq!(policy.delay_for_attempt(2), Duration::from_millis(200));
        assert_eq!(policy.delay_for_attempt(3), Duration::from_millis(300));
        assert_eq!(policy.delay_for_attempt(20), Duration::from_millis(300));
    }

    #[test]
    fn ws_url_validation_enforces_egress_cidrs_and_tls() {
        let local = EgressRule::LocalOnly {
            cidrs: vec!["127.0.0.1/32".to_string(), "192.168.1.0/24".to_string()],
        };
        assert!(validate_ws_url_against_egress("ws://127.0.0.1:8123/api/websocket", &local).is_ok());
        assert!(validate_ws_url_against_egress("ws://192.168.1.42:8123/api/websocket", &local).is_ok());
        assert!(validate_ws_url_against_egress("ws://localhost:8123/api/websocket", &local).is_ok());
        // Public IP, unlisted private IP, DNS name, and embedded creds MUST fail under LocalOnly!
        assert!(validate_ws_url_against_egress("ws://8.8.8.8:8123/api/websocket", &local).is_err());
        assert!(validate_ws_url_against_egress("ws://10.0.0.5:8123/api/websocket", &local).is_err());
        assert!(validate_ws_url_against_egress("ws://ha.example.com/api/websocket", &local).is_err());
        assert!(validate_ws_url_against_egress("ws://user:pass@127.0.0.1:8123/api/websocket", &local).is_err());

        // HostPattern requires wss:// and matching host pattern.
        let remote = EgressRule::HostPattern {
            hosts: vec!["*.example.com".to_string()],
        };
        assert!(validate_ws_url_against_egress("wss://ha.example.com/api/websocket", &remote).is_ok());
        assert!(validate_ws_url_against_egress("ws://ha.example.com/api/websocket", &remote).is_err());
        assert!(validate_ws_url_against_egress("wss://evil.org/api/websocket", &remote).is_err());
        assert!(validate_ws_url_against_egress("wss://ha.example.com/api/websocket", &EgressRule::None).is_err());
    }

    #[test]
    fn manifest_uses_real_current_timestamps_and_honest_secret_mode() {
        let now = Utc::now();
        let cfg = HaBridgeConfig::new(
            "ws://127.0.0.1:8123/api/websocket",
            SecretToken::from_token("secret://ha_local", "tok"),
        );
        let manifest = HaBridgeAdapter::build_manifest(&cfg);
        manifest.validate().expect("local direct token manifest valid");
        assert_eq!(manifest.principal_kind, PrincipalKind::Adapter);
        assert!(manifest.sandbox.contains(&SandboxCapability::Secret(
            SecretMode::DirectLocalOnly {
                handle: "secret://ha_local".to_string()
            }
        )));
        for grant in &manifest.bus_grants {
            assert!(
                grant.created_at <= now + chrono::Duration::seconds(5),
                "grant created_at must be a real current timestamp, got {}",
                grant.created_at
            );
        }

        // Direct local token + internet egress MUST be rejected by Exfiltration Triangle!
        let bad_cfg = HaBridgeConfig::new(
            "wss://ha.example.com/api/websocket",
            SecretToken::from_token("secret://ha_local", "tok"),
        )
        .with_egress(EgressRule::HostPattern {
            hosts: vec!["ha.example.com".to_string()],
        });
        assert!(bad_cfg.validate().is_err());
        assert!(HaBridgeAdapter::build_manifest(&bad_cfg).validate().is_err());

        // Opaque handle + internet egress passes and marks ExternalUntrusted!
        let remote_cfg = HaBridgeConfig::new(
            "wss://ha.example.com/api/websocket",
            SecretToken::opaque_handle(
                "secret://ha_cloud",
                Arc::new(StaticSecretResolver::new("tok")),
            ),
        )
        .with_egress(EgressRule::HostPattern {
            hosts: vec!["ha.example.com".to_string()],
        });
        remote_cfg.validate().expect("opaque internet config valid");
        let remote_manifest = HaBridgeAdapter::build_manifest(&remote_cfg);
        assert_eq!(
            remote_manifest.principal_kind,
            PrincipalKind::ExternalUntrusted
        );
    }

    #[test]
    fn expired_request_detection_is_exact() {
        let mut req = Event::request(
            ThingId::mint(),
            Path::new("/ha/kitchen/light.lamp").unwrap(),
            crate::schemas::schema_switch(),
            json!({ "on": true }),
            500,
            PrincipalId::new("/clients/test").unwrap(),
            Origin::Human,
        );
        let base = Utc::now();
        req.timestamp = base - chrono::Duration::milliseconds(600);
        assert!(is_request_expired(&req, base));

        req.timestamp = base - chrono::Duration::milliseconds(100);
        assert!(!is_request_expired(&req, base));
    }
}
