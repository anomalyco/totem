//! `plugin.toml`, the one file of data a plugin author writes, and [`PluginManifest::derive`],
//! the one function that turns it into everything the hub enforces.
//!
//! An author writes no capability, no schema, no safety class and no grant. The same `derive()`
//! runs when a plugin is tested, installed and loaded, so the three can never disagree. Every
//! mistake is refused with one plain sentence.

mod oauth;
pub use oauth::{BootstrapPlan, ClientId, OAuthDecl, OAuthPlan, OAUTH_ACCESS};

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::traits::{validate_profile, StandardProfile};
use serde::{Deserialize, Serialize};
use wrath_adapter_vault::egress::{EgressOptions, HttpAuth};
use wrath_core::{
    is_private_ipv4_cidr, parse_ipv4_cidr, validate_sandbox_capabilities, AdapterManifest,
    BusAction, CoreError, DeviceProfile, EgressRule, Grant, GrantEffect, GrantTarget,
    ManifestError, Path, PathGlob, PrincipalId, PrincipalKind, SandboxCapability, SchemaName,
    SchemaPattern, SecretMode, SubscriberClass,
};

/// The app's catalog categories.
pub const CATEGORIES: &[&str] = &[
    "lights", "climate", "security", "media", "hubs", "sensors", "energy", "other",
];

/// The local ranges a LAN plugin reaches unless it narrows them: RFC 1918 only.
pub const DEFAULT_LAN_CIDRS: &[&str] = &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

/// What every plugin's private store may hold: enough to remember the devices it found.
pub const PLUGIN_KV_BYTES: u32 = 64 * 1024;

/// How long one UDP request waits for its reply.
pub const UDP_TIMEOUT: Duration = Duration::from_millis(1_000);
/// How long one framed TCP request to a device on the local network waits.
pub const TCP_TIMEOUT: Duration = Duration::from_millis(2_500);
/// How long one HTTP request to a device on the local network waits.
pub const LAN_HTTP_TIMEOUT: Duration = Duration::from_millis(2_500);
/// How long one request to a cloud service waits.
pub const CLOUD_TIMEOUT: Duration = Duration::from_millis(5_000);
/// The most time one poll tick spends waiting on requests.
pub const TICK_BUDGET: Duration = Duration::from_millis(10_000);
/// The most devices read in one tick.
pub const MAX_POLLS_PER_TICK: usize = 8;

/// The schema every plugin answers a refused request with.
pub const ADAPTER_ERROR_SCHEMA: &str = "adapter.error@1";

const MAX_EVERY_SECS: u32 = 86_400;
const MAX_STALE_AFTER: u32 = 100;
const MAX_PROFILES: usize = 32;
const MAX_FIELDS: usize = 32;

/// A refusal of a `plugin.toml`: one plain sentence.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ManifestProblem(pub String);

fn problem<T>(message: impl Into<String>) -> Result<T, ManifestProblem> {
    Err(ManifestProblem(message.into()))
}

/// The authoring file, exactly as written. `deny_unknown_fields` everywhere: a typo is an error.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub category: String,
    pub summary: String,
    #[serde(default)]
    pub udp: Option<UdpSection>,
    #[serde(default)]
    pub tcp: Option<TcpSection>,
    #[serde(default)]
    pub http: Option<HttpSection>,
    #[serde(default)]
    pub discovery: DiscoverySection,
    #[serde(default)]
    pub poll: PollSection,
    #[serde(default)]
    pub profiles: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub ranges: RangesSection,
    #[serde(default)]
    pub fields: Vec<FieldDecl>,
    /// Never allowed: the build takes the version from `Cargo.toml`.
    #[serde(default)]
    version: Option<toml::Value>,
}

/// `[udp]`: a LAN datagram plugin.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpSection {
    pub port: u16,
    #[serde(default)]
    pub cidrs: Option<Vec<String>>,
}

/// Wire framing for a `[tcp]` plugin.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpFraming {
    /// Text or JSON lines terminated by `\n` (or `\r\n`).
    #[default]
    Newline,
    /// Binary frames prefixed with a 4-byte big-endian unsigned length.
    LengthU32Be,
}

/// `[tcp]`: a framed TCP plugin on the local network.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpSection {
    #[serde(default)]
    pub raw: bool,
    pub secret: Option<String>,
    pub port: u16,
    #[serde(default)]
    pub framing: TcpFraming,
    #[serde(default)]
    pub cidrs: Option<Vec<String>>,
}

/// The push stream protocol for `[http] stream`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Sse,
    Ws,
}

/// `[http] stream`: a host-owned long-lived SSE or WebSocket push stream.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamDecl {
    pub kind: StreamKind,
    pub path: String,
}

/// `[http]`: a cloud API (`base_url`) or HTTP devices on the local network.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpSection {
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default)]
    pub auth: Option<AuthDecl>,
    #[serde(default)]
    pub cleartext: bool,
    #[serde(default)]
    pub stream: Option<StreamDecl>,
}

/// `[http] auth`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "scheme", rename_all = "lowercase", deny_unknown_fields)]
pub enum AuthDecl {
    Basic { user: String, secret: String },
    Digest { user: String, secret: String },
    Bearer { secret: String },
    OAuth2(Box<OAuthDecl>),
    SignedMd5 { secret: String },
    HmacSha256 { secret: String },
    EncryptedCbc { secret: String },
}

/// `[discovery]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverySection {
    #[serde(default)]
    pub probe: Option<String>,
    #[serde(default)]
    pub broadcast: bool,
    #[serde(default)]
    pub targets: Option<String>,
    #[serde(default)]
    pub mdns: Option<String>,
    #[serde(default)]
    pub ssdp_st: Option<String>,
    #[serde(default = "default_discovery_secs")]
    pub every_secs: u32,
}

impl Default for DiscoverySection {
    fn default() -> Self {
        Self {
            probe: None,
            broadcast: false,
            targets: None,
            mdns: None,
            ssdp_st: None,
            every_secs: default_discovery_secs(),
        }
    }
}

fn default_discovery_secs() -> u32 {
    300
}

/// `[poll]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollSection {
    #[serde(default)]
    pub request: Option<String>,
    #[serde(default = "default_poll_secs")]
    pub every_secs: u32,
    #[serde(default = "default_true")]
    pub confirm: bool,
    #[serde(default = "default_stale_after")]
    pub stale_after: u32,
}

impl Default for PollSection {
    fn default() -> Self {
        Self {
            request: None,
            every_secs: default_poll_secs(),
            confirm: true,
            stale_after: default_stale_after(),
        }
    }
}

fn default_poll_secs() -> u32 {
    30
}

fn default_true() -> bool {
    true
}

fn default_stale_after() -> u32 {
    3
}

/// `[ranges]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangesSection {
    #[serde(default = "default_kelvin")]
    pub kelvin: [u32; 2],
}

impl Default for RangesSection {
    fn default() -> Self {
        Self {
            kelvin: default_kelvin(),
        }
    }
}

fn default_kelvin() -> [u32; 2] {
    [1_000, 20_000]
}

/// One setup form field as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldDecl {
    pub key: String,
    pub label: String,
    pub kind: FieldKind,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub help: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub items: Vec<FieldDecl>,
}

/// The app's field kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    Secret,
    Host,
    Number,
    Toggle,
    Select,
    Group,
}

/// One field of the setup form the app renders, derived from `[[fields]]` and `targets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldSpec {
    pub key: String,
    pub label: String,
    pub kind: FieldKind,
    pub required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<FieldSpec>,
    /// Shown above a secret that crosses the local network unencrypted (`cleartext = true`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleartext_warning: Option<String>,
}

impl FieldSpec {
    fn plain(key: &str, label: &str, kind: FieldKind) -> Self {
        Self {
            key: key.to_string(),
            label: label.to_string(),
            kind,
            required: true,
            help: None,
            options: Vec::new(),
            items: Vec::new(),
            cleartext_warning: None,
        }
    }
}

/// How a plugin reaches its devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    /// Datagrams to devices on the local network.
    Udp { port: u16 },
    /// HTTP to devices on the local network.
    LanHttp { port: u16 },
    /// HTTPS to one cloud service.
    CloudHttp { base_url: String, host: String },
}

/// Whether the plugin's devices are on the home network or behind an online account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Connection {
    Local,
    Cloud,
}

/// Host-owned framed TCP configuration for a `[tcp]` plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPlan {
    pub port: u16,
    pub framing: TcpFraming,
}

/// Host-owned push stream configuration for `[http] stream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPlan {
    pub kind: StreamKind,
    pub path: String,
}

/// A JSON request and response protected with a vault key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyAuth {
    SignedMd5,
    HmacSha256,
    EncryptedCbc,
}

/// The HTTP rules the broker applies for this plugin.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HttpPlan {
    /// Sent on every call; `secret://<field>` values are injected by the broker.
    pub headers: BTreeMap<String, String>,
    /// Added to every call's query; `secret://<field>` values are injected by the broker.
    pub query: BTreeMap<String, String>,
    pub auth: Option<HttpAuth>,
    pub body_auth: Option<(BodyAuth, String)>,
    pub oauth: Option<OAuthPlan>,
    pub cleartext: bool,
    /// Optional host-owned SSE or WebSocket push stream.
    pub stream: Option<StreamPlan>,
}

/// How devices are found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryPlan {
    /// UDP/TCP: the probe frame as text. HTTP: the GET path.
    pub probe: Option<String>,
    pub broadcast: bool,
    /// The form field whose items carry a `host` to probe.
    pub targets: Option<String>,
    /// Optional RFC 6763 mDNS service type (for example `_wled._tcp`).
    pub mdns: Option<String>,
    /// Optional SSDP Search Target (`ST`) value.
    pub ssdp_st: Option<String>,
    pub every_secs: u32,
}

/// How devices are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PollPlan {
    /// UDP: the state datagram as text, unless the codec builds its own.
    pub request: Option<String>,
    pub every_secs: u32,
    pub confirm: bool,
    pub stale_after: u32,
}

/// Everything [`PluginManifest::derive`] produces.
#[derive(Debug, Clone)]
pub struct Derived {
    pub(crate) instance: Option<(PrincipalId, Path)>,
    /// Script supplies its own framing, with bounded exact reads.
    pub(crate) raw_tcp: bool,
    pub id: String,
    pub name: String,
    pub category: String,
    pub summary: String,
    pub transport: Transport,
    /// Set when the plugin uses `[tcp]` framed LAN connections instead of HTTP/UDP.
    pub tcp: Option<TcpPlan>,
    /// The private ranges a LAN plugin reaches (empty for a cloud plugin).
    pub lan_cidrs: Vec<String>,
    pub capabilities: Vec<SandboxCapability>,
    pub profiles: BTreeMap<String, DeviceProfile>,
    pub fields: Vec<FieldSpec>,
    pub http: HttpPlan,
    pub discovery: DiscoveryPlan,
    pub poll: PollPlan,
    pub kelvin: (u32, u32),
    pub polls_per_tick: usize,
    pub request_timeout: Duration,
    /// Whether any profile has a trait that takes requests.
    pub controls_devices: bool,
    /// The secret fields, by key.
    pub secret_fields: Vec<String>,
}

impl Derived {
    /// `/adapters/<id>`.
    pub fn principal(&self) -> PrincipalId {
        if let Some((owner, _)) = &self.instance {
            return owner.clone();
        }
        PrincipalId::new(format!("/adapters/{}", self.id)).expect("a checked id is a path segment")
    }

    // A local transport can have a command outstanding while unrelated
    // status reports arrive. Only its explicit reply completes that command.
    pub(crate) fn explicit_ack(&self) -> bool {
        self.instance.is_some() && matches!(self.id.as_str(), "ev" | "bambu")
    }

    /// `/<id>`.
    pub fn owned_prefix(&self) -> Path {
        if let Some((_, path)) = &self.instance {
            return path.clone();
        }
        Path::new(format!("/{}", self.id)).expect("a checked id is a path segment")
    }

    /// Whether this plugin uses host-owned framed TCP on the local network.
    pub fn is_tcp(&self) -> bool {
        self.tcp.is_some()
    }

    /// Local or cloud.
    pub fn connection(&self) -> Connection {
        match self.transport {
            Transport::CloudHttp { .. } => Connection::Cloud,
            _ => Connection::Local,
        }
    }

    /// How often one device is read with `devices` devices: `every_secs * ceil(devices /
    /// polls_per_tick)`.
    pub fn read_period_secs(&self, devices: usize) -> u64 {
        let ticks = devices.max(1).div_ceil(self.polls_per_tick.max(1));
        u64::from(self.poll.every_secs) * ticks as u64
    }

    /// Every schema the plugin publishes or answers with, sorted.
    pub fn emitted_schemas(&self) -> Vec<SchemaName> {
        let mut set: BTreeSet<SchemaName> = self
            .profiles
            .values()
            .flat_map(DeviceProfile::published)
            .collect();
        if self.explicit_ack() {
            set.insert(wrath_adapter_sdk::adapter_ack_name());
        }
        set.insert(SchemaName::parse(ADAPTER_ERROR_SCHEMA).expect("static schema is valid"));
        set.into_iter().collect()
    }

    /// Every schema the plugin answers requests on, sorted.
    pub fn accepted_schemas(&self) -> Vec<SchemaName> {
        let set: BTreeSet<SchemaName> = self
            .profiles
            .values()
            .flat_map(DeviceProfile::accepts)
            .collect();
        set.into_iter().collect()
    }

    /// The adapter manifest the hub starts this plugin under: Emit on what it publishes,
    /// Receive on what it answers, both under `/<id>/**`, and nothing else.
    pub fn adapter_manifest(&self, version: &str) -> AdapterManifest {
        let principal = self.principal();
        let owned = self.owned_prefix();
        let glob = PathGlob::new(format!("{}/**", owned.as_str())).expect("a valid glob");
        let mut bus_grants = Vec::new();
        let emitted = self.emitted_schemas();
        let accepted = self.accepted_schemas();
        for (action, schemas) in [(BusAction::Emit, &emitted), (BusAction::Receive, &accepted)] {
            for schema in schemas {
                bus_grants.push(Grant::new(
                    principal.clone(),
                    action,
                    GrantTarget::PathGlob(glob.clone()),
                    SchemaPattern::Exact(schema.clone()),
                    GrantEffect::Allow,
                    PrincipalId::root(),
                ));
            }
        }
        // The engine says how the plugin's connection is, at `/<id>/connection`.
        let health = SchemaName::adapter_health();
        bus_grants.push(Grant::new(
            principal.clone(),
            BusAction::Emit,
            GrantTarget::ExactPath(
                Path::new(format!("{}/connection", owned.as_str())).expect("a valid path"),
            ),
            SchemaPattern::Exact(health.clone()),
            GrantEffect::Allow,
            PrincipalId::root(),
        ));
        let mut emitted = emitted;
        emitted.push(health);
        AdapterManifest {
            name: self
                .principal()
                .as_str()
                .trim_start_matches("/adapters/")
                .to_owned(),
            version: version.to_string(),
            principal,
            principal_kind: PrincipalKind::Adapter,
            subscriber_class: SubscriberClass::Standard,
            owned_prefix: owned,
            is_policy_adapter: false,
            schemas_emitted: emitted,
            schemas_accepted: accepted,
            bus_grants,
            sandbox: self.capabilities.clone(),
        }
    }

    /// The broker's rules for this plugin's HTTP calls.
    pub fn egress_options(&self) -> EgressOptions {
        let mut options = EgressOptions::plugin(self.http.auth.clone(), self.http.cleartext);
        if self.http.oauth.is_some() {
            options.unset_secret = wrath_adapter_vault::egress::UnsetSecret::Refuse;
        }
        options
    }
}

fn is_segment(raw: &str, max: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max
        && raw.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !raw.ends_with('-')
}

fn is_field_key(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 48
        && raw.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_header_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates an RFC 6763 DNS-SD / mDNS service type such as `_wled._tcp` or `_hap._udp`.
pub fn is_valid_mdns_service_type(raw: &str) -> bool {
    let mut parts = raw.split('.');
    let (Some(service), Some(proto), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if proto != "_tcp" && proto != "_udp" {
        return false;
    }
    let Some(name) = service.strip_prefix('_') else {
        return false;
    };
    if name.is_empty() || name.len() > 15 {
        return false;
    }
    if name.starts_with('-') || name.ends_with('-') || name.contains("--") {
        return false;
    }
    let has_letter = name.bytes().any(|b| b.is_ascii_alphabetic());
    has_letter
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates an SSDP Search Target (`ST`) token: non-empty printable ASCII with no whitespace
/// or control characters.
pub fn is_valid_ssdp_st(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= 256 && raw.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn rfc1918_only(cidrs: &[String]) -> Result<(), ManifestProblem> {
    for cidr in cidrs {
        let inside = parse_ipv4_cidr(cidr).is_some()
            && !cidr.trim().starts_with("127.")
            && is_private_ipv4_cidr(cidr);
        if !inside {
            return problem(format!(
                "'{cidr}' is not inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16"
            ));
        }
    }
    Ok(())
}

fn capitalised(key: &str) -> String {
    let spaced = key.replace(['_', '-'], " ");
    let mut chars = spaced.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn field_spec(decl: &FieldDecl) -> Result<FieldSpec, ManifestProblem> {
    if !is_field_key(&decl.key) {
        return problem(format!(
            "'{}' is not a field key: use one lowercase word of letters, digits and underscores",
            decl.key
        ));
    }
    if decl.label.trim().is_empty() {
        return problem(format!("the field '{}' needs a label", decl.key));
    }
    match decl.kind {
        FieldKind::Select if decl.options.is_empty() => {
            return problem(format!("the select field '{}' needs options", decl.key));
        }
        FieldKind::Group if decl.items.is_empty() => {
            return problem(format!("the group field '{}' needs items", decl.key));
        }
        _ => {}
    }
    if decl.kind != FieldKind::Group && !decl.items.is_empty() {
        return problem(format!("only a group field has items, not '{}'", decl.key));
    }
    let mut items = Vec::new();
    for item in &decl.items {
        if matches!(item.kind, FieldKind::Group | FieldKind::Secret) {
            return problem(format!(
                "the group '{}' cannot hold a {} field",
                decl.key,
                if item.kind == FieldKind::Group {
                    "group"
                } else {
                    "secret"
                }
            ));
        }
        items.push(field_spec(item)?);
    }
    Ok(FieldSpec {
        key: decl.key.clone(),
        label: decl.label.trim().to_string(),
        kind: decl.kind,
        required: decl.required,
        help: decl.help.clone(),
        options: decl.options.clone(),
        items,
        cleartext_warning: None,
    })
}

fn profile_problem(err: CoreError) -> ManifestProblem {
    match err {
        CoreError::Manifest(ManifestError::InvalidDeviceProfile(message)) => {
            ManifestProblem(message)
        }
        other => ManifestProblem(other.to_string()),
    }
}

/// The secret field names a value mentions (`secret://<field>` anywhere in it).
fn secrets_named(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = value;
    while let Some(at) = rest.find("secret://") {
        let after = &rest[at + "secret://".len()..];
        let field: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        rest = &after[field.len()..];
        out.push(field);
    }
    out
}

impl PluginManifest {
    /// Parses `plugin.toml`. A TOML mistake, including an unknown key, says where it is.
    pub fn parse(text: &str) -> Result<Self, ManifestProblem> {
        toml::from_str(text).map_err(|err| ManifestProblem(err.to_string().trim().to_string()))
    }

    /// Everything the hub enforces, from the file alone.
    pub fn derive(&self) -> Result<Derived, ManifestProblem> {
        self.derive_inner(None, None)
    }

    /// [`PluginManifest::derive`], with the LAN ranges replaced by `cidrs` (private IPv4,
    /// loopback allowed). For test rigs that reach a fake device on `127.0.0.1`: no
    /// `plugin.toml` can name loopback, and nothing that loads a plugin calls this.
    pub fn derive_with_lan_ranges(&self, cidrs: &[&str]) -> Result<Derived, ManifestProblem> {
        self.derive_inner(Some(cidrs), None)
    }

    pub(crate) fn derive_script(
        &self,
        ranges: Option<&[&str]>,
        tls: bool,
    ) -> Result<Derived, ManifestProblem> {
        self.derive_inner(ranges, Some(tls))
    }

    fn check_identity(&self) -> Result<(), ManifestProblem> {
        if self.version.is_some() {
            return problem("remove version from plugin.toml: the build takes it from Cargo.toml");
        }
        if !is_segment(&self.id, 32) {
            return problem(format!(
                "'{}' is not a plugin id: use one lowercase word of letters, digits and dashes",
                self.id
            ));
        }
        if self.name.trim().is_empty() {
            return problem("give the plugin a name");
        }
        if self.summary.trim().is_empty() {
            return problem("give the plugin a one-line summary");
        }
        if !CATEGORIES.contains(&self.category.as_str()) {
            return problem(format!(
                "'{}' is not a category; use one of {}",
                self.category,
                CATEGORIES.join(", ")
            ));
        }
        Ok(())
    }

    fn derive_inner(
        &self,
        ranges: Option<&[&str]>,
        script_tls: Option<bool>,
    ) -> Result<Derived, ManifestProblem> {
        for cidr in ranges.unwrap_or_default() {
            if !is_private_ipv4_cidr(cidr) {
                return problem(format!("'{cidr}' is not a private IPv4 range"));
            }
        }
        let lan_override =
            ranges.map(|cidrs| cidrs.iter().map(|c| (*c).to_owned()).collect::<Vec<_>>());
        self.check_identity()?;

        // Fields first: the transport checks name them.
        if self.fields.len() > MAX_FIELDS {
            return problem(format!("a setup form has at most {MAX_FIELDS} fields"));
        }
        let mut fields: Vec<FieldSpec> = Vec::new();
        for decl in &self.fields {
            let spec = field_spec(decl)?;
            if fields.iter().any(|f| f.key == spec.key) {
                return problem(format!("the field '{}' is declared twice", spec.key));
            }
            fields.push(spec);
        }
        let secret_fields: Vec<String> = fields
            .iter()
            .filter(|f| f.kind == FieldKind::Secret)
            .map(|f| f.key.clone())
            .collect();

        // Transport (Exfiltration Triangle: local UDP/TCP never stacks with HTTP/internet).
        let (transport, tcp_plan, lan_cidrs, http) = match (&self.udp, &self.tcp, &self.http) {
            (Some(_), None, Some(_)) => {
                return problem("a plugin talks over [udp] or [http], not both: local datagrams never stack with web requests");
            }
            (None, Some(_), Some(_)) => {
                return problem("a plugin talks over [tcp] or [http], not both: local TCP connections never stack with web requests");
            }
            (Some(_), Some(_), _) => {
                return problem("a plugin talks over [udp], [tcp] or [http], never more than one");
            }
            (None, None, None) => {
                return problem("a plugin needs [udp], [tcp] or [http] to reach its devices");
            }
            (Some(udp), None, None) => {
                if udp.port < wrath_core::MIN_UDP_LAN_PORT {
                    return problem(format!(
                        "[udp] port {} belongs to the computer's own services; a device port is 1024 or above",
                        udp.port
                    ));
                }
                let cidrs = lan_ranges(udp.cidrs.as_ref(), lan_override.as_ref())?;
                (
                    Transport::Udp { port: udp.port },
                    None,
                    cidrs,
                    HttpPlan::default(),
                )
            }
            (None, Some(tcp), None) => {
                if tcp
                    .secret
                    .as_ref()
                    .is_some_and(|name| !tcp.raw || !secret_fields.contains(name))
                {
                    return problem("a TCP key must name a declared secret of a raw TCP script");
                }
                if tcp.raw && script_tls.is_none() {
                    return problem("raw TCP requires a script");
                }
                if tcp.port < crate::tcp::MIN_TCP_LAN_PORT && !(tcp.port == 502 && tcp.raw) {
                    return problem(format!(
                        "[tcp] port {} belongs to the computer's own services; a device port is 1024 or above",
                        tcp.port
                    ));
                }
                let cidrs = lan_ranges(tcp.cidrs.as_ref(), lan_override.as_ref())?;
                (
                    Transport::LanHttp { port: tcp.port },
                    Some(TcpPlan {
                        port: tcp.port,
                        framing: tcp.framing,
                    }),
                    cidrs,
                    HttpPlan::default(),
                )
            }
            (None, None, Some(section)) => {
                let (transport, cidrs, http) = http_transport(
                    section,
                    lan_override.as_ref(),
                    &fields,
                    script_tls.unwrap_or(false),
                )?;
                if http.body_auth.is_some() && (script_tls.is_none() || section.base_url.is_some())
                {
                    return problem("JSON body authentication requires a LAN HTTP script");
                }
                (transport, None, cidrs, http)
            }
        };
        let is_udp = matches!(transport, Transport::Udp { .. });
        let is_tcp = tcp_plan.is_some();
        let is_cloud = matches!(transport, Transport::CloudHttp { .. });

        // Every secret field is sent somewhere.
        for secret in &secret_fields {
            if self.tcp.as_ref().and_then(|t| t.secret.as_ref()) == Some(secret) {
                continue;
            }
            let named = |value: &String| secrets_named(value).iter().any(|s| s == secret);
            let used = http
                .body_auth
                .as_ref()
                .is_some_and(|(_, key)| key == secret)
                || http.oauth.as_ref().is_some_and(|o| o.uses_secret(secret))
                || http.headers.values().any(named)
                || http.query.values().any(named)
                || http
                    .auth
                    .as_ref()
                    .is_some_and(|auth| auth.secret() == secret);
            if !used {
                return problem(format!(
                    "the secret field '{secret}' is never sent; name it in [http] headers, query or auth"
                ));
            }
        }

        self.check_discovery(is_udp, is_tcp, is_cloud, script_tls.is_some())?;
        let has_auto_discovery = self.discovery.broadcast
            || self.discovery.mdns.is_some()
            || self.discovery.ssdp_st.is_some();
        if let Some(targets) = &self.discovery.targets {
            match fields.iter().find(|f| &f.key == targets) {
                Some(field) => {
                    let has_host = field.kind == FieldKind::Group
                        && field
                            .items
                            .iter()
                            .any(|i| i.key == "host" && i.kind == FieldKind::Host);
                    if !has_host {
                        return problem(format!(
                            "[discovery] targets names '{targets}', which must be a group whose items have a host field"
                        ));
                    }
                }
                None => {
                    let mut group =
                        FieldSpec::plain(targets, &capitalised(targets), FieldKind::Group);
                    group.required = !has_auto_discovery;
                    group.items = vec![
                        FieldSpec::plain("name", "Name", FieldKind::Text),
                        FieldSpec::plain("host", "Address", FieldKind::Host),
                    ];
                    fields.insert(0, group);
                }
            }
        }

        self.check_poll(is_udp, is_tcp)?;
        let [low, high] = self.ranges.kelvin;
        if !(1_000..=20_000).contains(&low) || !(1_000..=20_000).contains(&high) || low >= high {
            return problem(format!(
                "[ranges] kelvin must be [low, high] with 1000 <= low < high <= 20000, not [{low}, {high}]"
            ));
        }
        let profiles = self.derive_profiles()?;
        let controls_devices = profiles.values().any(|p| !p.accepts().is_empty());

        // The setup screen says which secrets cross the LAN as they are.
        if http.cleartext {
            for field in fields.iter_mut().filter(|f| f.kind == FieldKind::Secret) {
                let named = |value: &String| secrets_named(value).contains(&field.key);
                let as_is = http.headers.values().any(named)
                    || http.query.values().any(named)
                    || matches!(&http.auth, Some(HttpAuth::Basic { secret, .. }) | Some(HttpAuth::Bearer { secret }) | Some(HttpAuth::Raw { secret }) if *secret == field.key);
                if as_is {
                    field.cleartext_warning =
                        Some(format!("{} crosses your network unencrypted", field.label));
                }
            }
        }

        let mut handles = secret_fields.clone();
        if let Some(oauth) = &http.oauth {
            for field in &mut fields {
                if oauth.requires(&field.key) {
                    field.required = true;
                }
            }
            handles.retain(|key| !oauth.uses_secret(key));
            handles.push(OAUTH_ACCESS.into());
        }
        let capabilities = capabilities_for(
            &transport,
            &lan_cidrs,
            self.discovery.broadcast,
            &handles,
            self.poll.every_secs,
        )?;
        let request_timeout = if tcp_plan.is_some() {
            TCP_TIMEOUT
        } else {
            match transport {
                Transport::Udp { .. } => UDP_TIMEOUT,
                Transport::LanHttp { .. } => LAN_HTTP_TIMEOUT,
                Transport::CloudHttp { .. } => CLOUD_TIMEOUT,
            }
        };
        let polls_per_tick = MAX_POLLS_PER_TICK
            .min((TICK_BUDGET.as_millis() / request_timeout.as_millis()) as usize)
            .max(1);

        Ok(Derived {
            instance: None,
            raw_tcp: self.tcp.as_ref().is_some_and(|tcp| tcp.raw),
            id: self.id.clone(),
            name: self.name.trim().to_string(),
            category: self.category.clone(),
            summary: self.summary.trim().to_string(),
            transport,
            tcp: tcp_plan,
            lan_cidrs,
            capabilities,
            profiles,
            fields,
            http,
            discovery: DiscoveryPlan {
                probe: self.discovery.probe.clone(),
                broadcast: self.discovery.broadcast,
                targets: self.discovery.targets.clone(),
                mdns: self.discovery.mdns.clone(),
                ssdp_st: self.discovery.ssdp_st.clone(),
                every_secs: self.discovery.every_secs,
            },
            poll: PollPlan {
                request: self.poll.request.clone(),
                every_secs: self.poll.every_secs,
                confirm: self.poll.confirm,
                stale_after: self.poll.stale_after,
            },
            kelvin: (low, high),
            polls_per_tick,
            request_timeout,
            controls_devices,
            secret_fields,
        })
    }

    fn check_discovery(
        &self,
        is_udp: bool,
        is_tcp: bool,
        is_cloud: bool,
        script: bool,
    ) -> Result<(), ManifestProblem> {
        let discovery = &self.discovery;
        if discovery.broadcast && !is_udp {
            return problem("[discovery] broadcast is for [udp] plugins; other plugins probe typed or discovered addresses");
        }
        if let Some(mdns) = &discovery.mdns {
            if is_cloud {
                return problem("a cloud plugin cannot use [discovery] mdns; mDNS only finds devices on the local network");
            }
            if !is_valid_mdns_service_type(mdns) {
                return problem(format!(
                    "[discovery] mdns '{mdns}' is not a valid RFC 6763 service type such as _wled._tcp or _hap._udp"
                ));
            }
        }
        if let Some(ssdp_st) = &discovery.ssdp_st {
            if is_cloud {
                return problem("a cloud plugin cannot use [discovery] ssdp_st; SSDP only finds devices on the local network");
            }
            if !is_valid_ssdp_st(ssdp_st) {
                return problem(format!(
                    "[discovery] ssdp_st '{ssdp_st}' must be a non-empty printable ASCII search target without spaces"
                ));
            }
        }
        if !script && !is_udp && !is_tcp {
            match &discovery.probe {
                Some(path) if path.starts_with('/') => {}
                Some(path) => {
                    return problem(format!(
                        "[discovery] probe '{path}' must be a path starting with /"
                    ));
                }
                None => {
                    return problem("an [http] plugin needs [discovery] probe: the path whose reply lists its devices");
                }
            }
        }
        if !(10..=MAX_EVERY_SECS).contains(&discovery.every_secs) {
            return problem(format!(
                "[discovery] every_secs must be from 10 to {MAX_EVERY_SECS}, not {}",
                discovery.every_secs
            ));
        }
        let has_auto =
            discovery.broadcast || discovery.mdns.is_some() || discovery.ssdp_st.is_some();
        match &discovery.targets {
            Some(_) if is_cloud => {
                problem("a cloud plugin finds its devices through base_url; remove [discovery] targets")
            }
            Some(targets) if !is_field_key(targets) => {
                problem(format!("[discovery] targets '{targets}' is not a field key"))
            }
            None if !script && !is_cloud && !has_auto => problem(
                "without [discovery] broadcast, mdns or ssdp_st, name a [discovery] targets field so people can type their devices' addresses",
            ),
            _ => Ok(()),
        }
    }

    fn check_poll(&self, is_udp: bool, is_tcp: bool) -> Result<(), ManifestProblem> {
        let poll = &self.poll;
        if poll.request.is_some() && !is_udp && !is_tcp {
            return problem(
                "[poll] request is for [udp] or [tcp] plugins; an HTTP codec builds its own poll",
            );
        }
        if !(1..=MAX_EVERY_SECS).contains(&poll.every_secs) {
            return problem(format!(
                "[poll] every_secs must be from 1 to {MAX_EVERY_SECS}, not {}",
                poll.every_secs
            ));
        }
        if !(1..=MAX_STALE_AFTER).contains(&poll.stale_after) {
            return problem(format!(
                "[poll] stale_after must be from 1 to {MAX_STALE_AFTER}, not {}",
                poll.stale_after
            ));
        }
        Ok(())
    }

    fn derive_profiles(&self) -> Result<BTreeMap<String, DeviceProfile>, ManifestProblem> {
        if self.profiles.is_empty() {
            return problem(
                "[profiles] names no profile: give at least one, such as plug = [\"switch\"]",
            );
        }
        if self.profiles.len() > MAX_PROFILES {
            return problem(format!("a plugin has at most {MAX_PROFILES} profiles"));
        }
        let mut profiles = BTreeMap::new();
        for (name, traits) in &self.profiles {
            let profile = DeviceProfile::new(name.clone(), traits).map_err(profile_problem)?;
            validate_profile(&profile).map_err(profile_problem)?;
            if !self.poll.confirm {
                if let Some(moving) = profile.actuating_traits().first() {
                    return problem(format!(
                        "profile '{name}' has '{moving}', which moves something physical: [poll] confirm must stay true, so the answer is what the device did"
                    ));
                }
            }
            profiles.insert(name.clone(), profile);
        }
        Ok(profiles)
    }
}

fn lan_ranges(
    declared: Option<&Vec<String>>,
    lan_override: Option<&Vec<String>>,
) -> Result<Vec<String>, ManifestProblem> {
    if let Some(declared) = declared {
        if declared.is_empty() {
            return problem(
                "cidrs is empty: leave it out for the private ranges, or name the ones to reach",
            );
        }
        rfc1918_only(declared)?;
    }
    Ok(match (lan_override, declared) {
        (Some(cidrs), _) => cidrs.clone(),
        (None, Some(declared)) => declared.clone(),
        (None, None) => DEFAULT_LAN_CIDRS.iter().map(|c| (*c).to_string()).collect(),
    })
}

fn capabilities_for(
    transport: &Transport,
    lan_cidrs: &[String],
    broadcast: bool,
    secret_fields: &[String],
    every_secs: u32,
) -> Result<Vec<SandboxCapability>, ManifestProblem> {
    let mut capabilities = Vec::new();
    match transport {
        Transport::Udp { port } => capabilities.push(SandboxCapability::UdpLan {
            cidrs: lan_cidrs.to_vec(),
            ports: vec![*port],
            broadcast,
        }),
        Transport::CloudHttp { host, .. } if lan_cidrs.is_empty() => {
            capabilities.push(SandboxCapability::Egress(EgressRule::HostPattern {
                hosts: vec![host.clone()],
            }));
        }
        // Cloud test rigs get only the explicit loopback address.
        Transport::LanHttp { .. } | Transport::CloudHttp { .. } => {
            capabilities.push(SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: lan_cidrs.to_vec(),
            }));
        }
    }
    for secret in secret_fields {
        capabilities.push(SandboxCapability::Secret(SecretMode::OpaqueHandle {
            handle: format!("secret://{secret}"),
        }));
    }
    capabilities.push(SandboxCapability::Timer {
        min_interval_ms: every_secs.saturating_mul(1_000),
    });
    capabilities.push(SandboxCapability::Kv {
        max_bytes: PLUGIN_KV_BYTES,
    });
    validate_sandbox_capabilities(&capabilities).map_err(|e| ManifestProblem(e.to_string()))?;
    Ok(capabilities)
}

fn cloud_url(name: &str, raw: &str, loopback: bool) -> Result<url::Url, ManifestProblem> {
    let url =
        url::Url::parse(raw).map_err(|_| ManifestProblem(format!("[http] {name} is not a URL")))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || raw.contains('\\')
        || raw.chars().any(char::is_whitespace)
        || raw.starts_with("https:///")
    {
        return problem(format!(
            "[http] {name} carries no credentials, query or fragment"
        ));
    }
    if loopback && url.scheme() == "http" && url.host_str() == Some("127.0.0.1") {
        return Ok(url);
    }
    if !raw.starts_with("https://") || url.scheme() != "https" {
        return problem(format!("[http] {name} must use https"));
    }
    if !matches!(url.host(), Some(url::Host::Domain(_))) {
        return problem(format!("[http] {name} must name its host, not an address"));
    }
    Ok(url)
}

fn http_transport(
    section: &HttpSection,
    lan_override: Option<&Vec<String>>,
    fields: &[FieldSpec],
    tls: bool,
) -> Result<(Transport, Vec<String>, HttpPlan), ManifestProblem> {
    let is_secret = |name: &str| {
        fields
            .iter()
            .any(|f| f.kind == FieldKind::Secret && f.key == name)
    };
    // Headers and query: a secret names a declared secret field.
    for (name, value) in &section.headers {
        if !is_header_name(name) {
            return problem(format!("'{name}' is not a header name"));
        }
        for field in secrets_named(value) {
            if !is_secret(&field) {
                return problem(format!(
                    "the header '{name}' names secret://{field}, which is not a secret field"
                ));
            }
        }
    }
    for (key, value) in &section.query {
        if key.is_empty() || key.contains("secret://") {
            return problem(format!("'{key}' is not a query key"));
        }
        match value.strip_prefix("secret://") {
            Some(field) if is_secret(field) => {}
            Some(field) => {
                return problem(format!(
                    "the query '{key}' names secret://{field}, which is not a secret field"
                ));
            }
            None if value.contains("secret://") => {
                return problem(format!(
                    "a secret in the query is a whole value: write {key} = \"secret://<field>\""
                ));
            }
            None => {}
        }
    }
    let loopback = lan_override.is_some_and(|ranges| {
        wrath_adapter_vault::ip_in_cidrs(std::net::Ipv4Addr::LOCALHOST.into(), ranges)
    });
    let checked_secret = |raw: &str| {
        let key = raw.strip_prefix("secret://").unwrap_or(raw);
        if !is_secret(key) {
            return problem(format!(
                "[http] auth names '{key}', which is not a secret field"
            ));
        }
        Ok(key.to_string())
    };
    let checked_user = |user: &str| {
        if user.trim().is_empty() {
            return problem("basic and digest auth need a user");
        }
        Ok(user.to_string())
    };
    let mut oauth = None;
    let mut body_auth = None;
    let auth = match &section.auth {
        Some(AuthDecl::HmacSha256 { secret }) => {
            body_auth = Some((BodyAuth::HmacSha256, checked_secret(secret)?));
            None
        }
        Some(AuthDecl::SignedMd5 { secret }) => {
            body_auth = Some((BodyAuth::SignedMd5, checked_secret(secret)?));
            None
        }
        Some(AuthDecl::EncryptedCbc { secret }) => {
            body_auth = Some((BodyAuth::EncryptedCbc, checked_secret(secret)?));
            None
        }
        None => None,
        Some(AuthDecl::OAuth2(decl)) => {
            if section.base_url.is_none() {
                return problem("oauth2 needs a cloud base_url");
            }
            let plan = decl.derive(fields, loopback)?;
            if section
                .headers
                .values()
                .chain(section.query.values())
                .flat_map(|value| secrets_named(value))
                .any(|key| plan.uses_secret(&key))
                || section
                    .headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("authorization"))
            {
                return problem("oauth2 credentials belong only in [http.auth]");
            }
            let raw = plan.raw_header;
            oauth = Some(plan);
            if raw {
                Some(HttpAuth::Raw {
                    secret: OAUTH_ACCESS.into(),
                })
            } else {
                Some(HttpAuth::Bearer {
                    secret: OAUTH_ACCESS.into(),
                })
            }
        }
        Some(AuthDecl::Bearer { secret }) => Some(HttpAuth::Bearer {
            secret: checked_secret(secret)?,
        }),
        Some(AuthDecl::Digest { user, secret }) => Some(HttpAuth::Digest {
            user: checked_user(user)?,
            secret: checked_secret(secret)?,
        }),
        Some(AuthDecl::Basic { user, secret }) => Some(HttpAuth::Basic {
            user: checked_user(user)?,
            secret: checked_secret(secret)?,
        }),
    };
    let stream = match &section.stream {
        None => None,
        Some(decl) => {
            if !decl.path.starts_with('/')
                || decl.path.contains(['?', '#', ' ', '\t', '\r', '\n'])
                || decl.path.contains("secret://")
            {
                return problem(format!(
                    "[http] stream path '{}' must start with / and contain no query, fragment, whitespace or secret placeholder (put query pairs in [http] query)",
                    decl.path
                ));
            }
            if section.base_url.is_some() {
                return problem(
                    "[http] stream is not supported with [http] base_url (HTTPS push streams are not yet enabled)",
                );
            }
            if matches!(auth, Some(HttpAuth::Digest { .. })) {
                return problem(
                    "[http] stream is not supported with digest auth; use basic, bearer or header/query secrets",
                );
            }
            Some(StreamPlan {
                kind: decl.kind,
                path: decl.path.clone(),
            })
        }
    };
    let plan = |cleartext| HttpPlan {
        headers: section.headers.clone(),
        query: section.query.clone(),
        auth: auth.clone(),
        body_auth: body_auth.clone(),
        oauth: oauth.clone(),
        cleartext,
        stream: stream.clone(),
    };

    if let Some(base_url) = &section.base_url {
        if section.port.is_some() || section.cidrs.is_some() || section.cleartext {
            return problem("port, cidrs and cleartext are for devices on the local network; a cloud plugin has only base_url");
        }
        let url = cloud_url("base_url", base_url, loopback)?;
        let host = url.host_str().expect("validated cloud host").to_string();
        let local = url.scheme() == "http";
        let base_url = base_url.trim_end_matches('/').to_string();
        return Ok((
            Transport::CloudHttp { base_url, host },
            if local {
                vec!["127.0.0.1/32".into()]
            } else {
                Vec::new()
            },
            plan(local),
        ));
    }

    let port = section.port.unwrap_or(80);
    if port == 0 {
        return problem("[http] port 0 is not a port");
    }
    let cidrs = lan_ranges(section.cidrs.as_ref(), lan_override)?;
    let secret_as_is = section.headers.values().any(|v| v.contains("secret://"))
        || section.query.values().any(|v| v.contains("secret://"))
        || matches!(
            auth,
            Some(HttpAuth::Basic { .. }) | Some(HttpAuth::Bearer { .. }) | Some(HttpAuth::Raw { .. })
        );
    if secret_as_is && !tls && !section.cleartext {
        return problem("on the local network a secret in a header, a query or basic/bearer auth crosses the LAN unencrypted; use digest, or add [http] cleartext = true if the device offers nothing better (the setup screen will say so)");
    }
    Ok((Transport::LanHttp { port }, cidrs, plan(section.cleartext)))
}
