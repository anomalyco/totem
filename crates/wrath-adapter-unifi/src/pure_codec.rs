//! The pure decision layer: every fact, path and request this adapter produces.
//!
//! # Split of responsibility
//!
//! - [`crate::inflate`], [`crate::packet`], [`crate::network`] and [`crate::protect`] are
//!   codecs: bytes in, validated values out.
//! - **This module owns every decision.** Given the policy and one input — a response body, an
//!   update packet, a poll tick — [`reduce`] returns the next [`UnifiState`] and the
//!   [`UnifiEffect`]s that state implies. It holds no socket, no clock, no lock and no random
//!   source, and it cannot abort the process.
//! - [`crate::adapter`] and [`crate::transport`] perform those effects and nothing else.
//!
//! Time enters only as data: every input carries `at_ms`, the caller's own millisecond clock,
//! so a recorded sequence of inputs replays to exactly the same facts. Secrets never enter
//! this module at all: a request carries a [`UnifiAuthKind`], and the shell resolves the
//! `secret://` handle and attaches the header.
//!
//! # Wrath surface
//!
//! | Path | Schemas | Meaning |
//! | --- | --- | --- |
//! | `<prefix>/console` | `availability@1` | whether this adapter's console source is answering |
//! | `<prefix>/presence/<person>` | `presence@1` | one tracked person's Wi-Fi presence |
//! | `<prefix>/cameras/<camera>` | `motion@1`, `detection@1`, `doorbell.ring@1`, `camera.status@1` | one UniFi Protect camera |
//!
//! # Presence hysteresis
//!
//! A tracked client becomes `home` only after it has been in the active-client table
//! continuously for `join_confirm_ms`, and becomes `away` only after it has been missing for
//! `leave_after_ms`. A phone that drops off one access point and reappears on another, or one
//! that idles off the network for a minute, therefore does not flip a person's presence. Leave
//! evaluation is skipped entirely while the console is not known to be answering, so an outage
//! of the console never turns into a false `away`.
//!
//! # What is deliberately not modelled
//!
//! - **No actuation.** This adapter accepts no Request. It reads.
//! - **No video.** Nothing here carries a stream URL or a frame.
//! - **No guessing.** A field the console did not report stays `None`; a smart-detection class
//!   this adapter does not model is dropped rather than mapped to the nearest one.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use chrono::{DateTime, Utc};
use uuid::{Builder as UuidBuilder, Uuid};

use crate::network::{parse_client_table, ClientTable, MacAddress, NetworkError, NetworkScan};
use crate::packet::{
    decode_update_packet, encode_subscribe_packet, is_valid_id, PayloadFrame, UpdatePacket,
};
use crate::protect::{
    parse_snapshot, parse_camera_update, parse_event_item, smart_kind, CameraFields,
    ProtectBootstrap, SmartKind,
};
use crate::schemas::{CameraStatus, UnifiSchema};

use wrath_adapter_camera::schemas::{
    is_valid_label, Availability, Detection, DetectionKind, DoorbellRing, MotionEvent,
};
use wrath_adapter_presence::schemas::{
    is_valid_person_slug, is_valid_presence_state, PresenceSourceContribution, PresenceSourceKind,
    PresenceState,
};
use wrath_adapter_vault::secret::{is_valid_secret_name, SECRET_SCHEME_PREFIX};

/// Largest number of tracked clients a policy may name.
pub const MAX_TRACKED_CLIENTS: usize = 64;

/// Largest number of cameras this adapter tracks.
pub const MAX_CAMERAS: usize = 64;

/// How many recent Protect event identifiers are remembered for de-duplication.
pub const MAX_RECENT_EVENT_IDS: usize = 64;

/// Longest path segment this adapter builds, in bytes.
pub const MAX_PATH_SEGMENT_LEN: usize = 48;

/// How many times a colliding camera slug is retried with a suffix before the camera is
/// refused a path.
pub const MAX_SLUG_COLLISION_ATTEMPTS: usize = 8;

/// Longest site name accepted, in bytes.
pub const MAX_SITE_LEN: usize = 64;

/// Largest number of subscribe items a policy may name.
pub const MAX_SUBSCRIBE_ITEMS: usize = 16;

/// Longest subscribe item accepted, in bytes.
pub const MAX_SUBSCRIBE_ITEM_LEN: usize = 32;

/// Longest `secret://` handle accepted, in bytes.
pub const MAX_SECRET_HANDLE_LEN: usize = 192;

/// Longest console host accepted, in bytes.
pub const MAX_HOST_LEN: usize = 64;

/// Upper bound on a hysteresis window: 24 hours, in milliseconds.
pub const MAX_HYSTERESIS_MS: i64 = 86_400_000;

/// Default time a client must stay in the client table before it counts as home.
pub const DEFAULT_JOIN_CONFIRM_MS: i64 = 5_000;

/// Default time a client must be missing before it counts as away.
pub const DEFAULT_LEAVE_AFTER_MS: i64 = 60_000;

/// Consecutive console failures before availability is reported `down`.
pub const AVAILABILITY_FAILURE_THRESHOLD: u32 = 3;

/// Skip two scheduled polls after a credential refusal before probing Protect again.
const PROTECT_AUTH_COOLDOWN: u8 = 2;

/// Confidence reported for a confirmed Wi-Fi presence reading.
///
/// One source can only ever be so sure, so this is a fixed documented constant rather than a
/// number invented per reading.
pub const PRESENCE_CONFIDENCE: f64 = 0.9;

/// Confidence reported for a detection the console scored nothing for.
///
/// `detection@1` requires a confidence, and Protect event items do not always carry a score.
/// `0.0` here means "the console reported no score", never "the detector was unsure".
pub const UNSCORED_DETECTION_CONFIDENCE: f64 = 0.0;

/// Largest response body this reducer will parse, in bytes.
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Path segment used for the console Thing.
pub const CONSOLE_SEGMENT: &str = "console";

/// Path segment used under the prefix for tracked people.
pub const PRESENCE_SEGMENT: &str = "presence";

/// Path segment used under the prefix for cameras.
pub const CAMERA_SEGMENT: &str = "cameras";

/// How a credential is presented to the console.
///
/// The secret itself never appears here; the shell resolves the handle and composes the
/// header from [`auth_header_name`] and [`auth_value_prefix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnifiAuthKind {
    /// A UniFi API key, sent as `X-API-Key`.
    ApiKey,
    /// A UniFi OS session cookie, sent as `Cookie: TOKEN=…`.
    SessionCookie,
    /// A bearer token, sent as `Authorization: Bearer …`.
    Bearer,
}

/// The header name a credential of this kind is sent in.
pub fn auth_header_name(kind: UnifiAuthKind) -> &'static str {
    match kind {
        UnifiAuthKind::ApiKey => "X-API-Key",
        UnifiAuthKind::SessionCookie => "Cookie",
        UnifiAuthKind::Bearer => "Authorization",
    }
}

/// The fixed prefix of the header value, before the secret itself.
pub fn auth_value_prefix(kind: UnifiAuthKind) -> &'static str {
    match kind {
        UnifiAuthKind::ApiKey => "",
        UnifiAuthKind::SessionCookie => "TOKEN=",
        UnifiAuthKind::Bearer => "Bearer ",
    }
}

/// Which console resource a request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPurpose {
    /// The UniFi Network active-client table.
    NetworkClients,
    /// The UniFi Protect bootstrap snapshot.
    ProtectBootstrap,
    /// The UniFi Protect updates socket.
    ProtectUpdates,
}

/// One request the shell must perform, described as data.
///
/// `path` is relative to the console origin and `query` is an ordered list of pairs, so the
/// shell builds the URL and this module never sees a URL parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiRequest {
    /// What the request is for.
    pub purpose: RequestPurpose,
    /// Path relative to the console origin, always beginning with `/`.
    pub path: String,
    /// Ordered query parameters.
    pub query: Vec<(String, String)>,
}

/// Why a console interaction failed, in terms that carry no address and no secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// The console could not be reached.
    Unreachable,
    /// The console certificate was rejected.
    Tls,
    /// The console refused the credential.
    Unauthorized,
    /// The console answered with something this adapter cannot read.
    Payload,
    /// The console did not answer in time.
    Timeout,
}

impl FailureKind {
    /// A bounded, address-free explanation suitable for an `availability@1` reason.
    pub fn reason(self) -> &'static str {
        match self {
            FailureKind::Unreachable => "unifi console could not be reached",
            FailureKind::Tls => "unifi console certificate was rejected",
            FailureKind::Unauthorized => "unifi console refused the credential",
            FailureKind::Payload => "unifi console answered with an unreadable payload",
            FailureKind::Timeout => "unifi console did not answer in time",
        }
    }
}

/// One tracked person and the client address that represents them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedClient {
    /// The client address to watch.
    pub mac: MacAddress,
    /// The person slug the presence Thing is mounted under.
    pub person_slug: String,
}

/// Everything the pure core needs to decide, with no I/O and no secret in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiPolicy {
    /// The path prefix this adapter owns.
    pub owned_prefix: String,
    /// The UniFi Network site name.
    pub site: String,
    /// `true` for a self-hosted Network application without the UniFi OS proxy prefix.
    pub legacy_network_api: bool,
    /// Poll local UniFi OS integration v1 resources using an API key.
    pub integration_api: bool,
    /// Whether the Network client table is polled.
    pub network_enabled: bool,
    /// Whether Protect bootstrap and updates are used.
    pub protect_enabled: bool,
    /// The clients whose presence is tracked.
    pub tracked_clients: Vec<TrackedClient>,
    /// How long a client must stay visible before it counts as home.
    pub join_confirm_ms: i64,
    /// How long a client must be missing before it counts as away.
    pub leave_after_ms: i64,
    /// Opt-in client action frames sent after the updates socket opens.
    pub subscribe_items: Vec<String>,
}

/// Every way a policy can be refused before anything is sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The owned prefix is not an absolute path.
    #[error("owned prefix must be an absolute path with no empty segment")]
    InvalidPrefix,
    /// The site name is empty, too long or carries a disallowed character.
    #[error("site must be 1 to 64 characters of [A-Za-z0-9_-]")]
    InvalidSite,
    /// Two tracked clients share a person slug or an address, or there are too many.
    #[error("tracked clients must be unique by address and by person slug, and at most {limit}")]
    InvalidTrackedClients {
        /// The cap that was exceeded.
        limit: usize,
    },
    /// A person slug is not a safe slug.
    #[error("person slug must be 1 to 32 characters of [a-z0-9_-]")]
    InvalidPersonSlug,
    /// A hysteresis window is negative or longer than a day.
    #[error("hysteresis window must be between 0 and {limit} milliseconds")]
    InvalidHysteresis {
        /// The cap that was exceeded.
        limit: i64,
    },
    /// A subscribe item is empty, too long or carries a disallowed character.
    #[error("subscribe item must be 1 to 32 characters of [A-Za-z0-9]")]
    InvalidSubscribeItem,
    /// Neither the Network nor the Protect side is enabled.
    #[error("at least one of the network or protect side must be enabled")]
    NothingEnabled,
}

impl UnifiPolicy {
    /// Builds a policy owning `owned_prefix`, with both sides enabled and no tracked clients.
    pub fn new(owned_prefix: impl Into<String>) -> Self {
        Self {
            owned_prefix: owned_prefix.into(),
            site: "default".to_string(),
            legacy_network_api: false,
            integration_api: false,
            network_enabled: true,
            protect_enabled: true,
            tracked_clients: Vec::new(),
            join_confirm_ms: DEFAULT_JOIN_CONFIRM_MS,
            leave_after_ms: DEFAULT_LEAVE_AFTER_MS,
            subscribe_items: Vec::new(),
        }
    }

    /// Overrides the UniFi Network site name.
    pub fn with_site(mut self, site: impl Into<String>) -> Self {
        self.site = site.into();
        self
    }

    /// Selects the self-hosted Network API shape, without the UniFi OS proxy prefix.
    pub fn with_legacy_network_api(mut self, legacy: bool) -> Self {
        self.legacy_network_api = legacy;
        self
    }

    /// Enables or disables the Network client table.
    pub fn with_network(mut self, enabled: bool) -> Self {
        self.network_enabled = enabled;
        self
    }

    /// Enables or disables Protect bootstrap and updates.
    pub fn with_protect(mut self, enabled: bool) -> Self {
        self.protect_enabled = enabled;
        self
    }

    /// Tracks one client as one person.
    pub fn with_tracked_client(mut self, mac: MacAddress, person_slug: impl Into<String>) -> Self {
        self.tracked_clients.push(TrackedClient {
            mac,
            person_slug: person_slug.into(),
        });
        self
    }

    /// Overrides the join and leave hysteresis windows.
    pub fn with_hysteresis(mut self, join_confirm_ms: i64, leave_after_ms: i64) -> Self {
        self.join_confirm_ms = join_confirm_ms;
        self.leave_after_ms = leave_after_ms;
        self
    }

    /// Names the opt-in client action frames sent after the updates socket opens.
    pub fn with_subscribe_items<I, S>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.subscribe_items = items.into_iter().map(Into::into).collect();
        self
    }

    /// Refuses a policy that could produce a bad path, a bad request or unbounded state.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if !is_valid_owned_prefix(&self.owned_prefix) {
            return Err(PolicyError::InvalidPrefix);
        }
        if !is_valid_site(&self.site) {
            return Err(PolicyError::InvalidSite);
        }
        if !self.network_enabled && !self.protect_enabled {
            return Err(PolicyError::NothingEnabled);
        }
        if self.tracked_clients.len() > MAX_TRACKED_CLIENTS {
            return Err(PolicyError::InvalidTrackedClients {
                limit: MAX_TRACKED_CLIENTS,
            });
        }
        let mut seen_slugs: BTreeMap<&str, ()> = BTreeMap::new();
        let mut seen_macs: BTreeMap<MacAddress, ()> = BTreeMap::new();
        for tracked in &self.tracked_clients {
            if !is_valid_person_slug(&tracked.person_slug) {
                return Err(PolicyError::InvalidPersonSlug);
            }
            if seen_slugs
                .insert(tracked.person_slug.as_str(), ())
                .is_some()
                || seen_macs.insert(tracked.mac, ()).is_some()
            {
                return Err(PolicyError::InvalidTrackedClients {
                    limit: MAX_TRACKED_CLIENTS,
                });
            }
        }
        for window in [self.join_confirm_ms, self.leave_after_ms] {
            if !(0..=MAX_HYSTERESIS_MS).contains(&window) {
                return Err(PolicyError::InvalidHysteresis {
                    limit: MAX_HYSTERESIS_MS,
                });
            }
        }
        if self.subscribe_items.len() > MAX_SUBSCRIBE_ITEMS {
            return Err(PolicyError::InvalidSubscribeItem);
        }
        for item in &self.subscribe_items {
            if item.is_empty()
                || item.len() > MAX_SUBSCRIBE_ITEM_LEN
                || !item.bytes().all(|byte| byte.is_ascii_alphanumeric())
            {
                return Err(PolicyError::InvalidSubscribeItem);
            }
        }
        Ok(())
    }
}

/// Returns `true` for an absolute prefix with safe, non-empty segments.
pub fn is_valid_owned_prefix(prefix: &str) -> bool {
    if !prefix.starts_with('/') || prefix.len() > 128 || prefix.ends_with('/') {
        return false;
    }
    let mut segments = 0usize;
    for segment in prefix.split('/').skip(1) {
        if segment.is_empty() || !is_safe_path_segment(segment) {
            return false;
        }
        segments = segments.saturating_add(1);
    }
    segments >= 1
}

fn is_safe_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_PATH_SEGMENT_LEN
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Returns `true` for a bounded UniFi site name.
pub fn is_valid_site(site: &str) -> bool {
    !site.is_empty()
        && site.len() <= MAX_SITE_LEN
        && site
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Returns `true` for a `secret://` handle whose every segment the vault would accept.
///
/// The prefix and the per-segment rule both come from `wrath-adapter-vault`, so this adapter
/// cannot invent a handle shape the vault would not resolve. `.` and `..` segments are
/// refused even though the vault's character rule allows dots.
pub fn is_valid_secret_handle(handle: &str) -> bool {
    let Some(rest) = handle.strip_prefix(SECRET_SCHEME_PREFIX) else {
        return false;
    };
    if rest.is_empty() || rest.len() > MAX_SECRET_HANDLE_LEN {
        return false;
    }
    let mut segments = 0usize;
    for segment in rest.split('/') {
        if segment == "." || segment == ".." || !is_valid_secret_name(segment) {
            return false;
        }
        segments = segments.saturating_add(1);
    }
    segments >= 1
}

/// Returns `true` when `host` may be dialled as a local console.
///
/// Only private, loopback and link-local address literals, and `.local` names, qualify. A
/// public address, a bare name that is not link-local, and anything with a port, a slash, a
/// control character or surrounding whitespace are all refused, so a console address can never
/// become a way out of the LAN. The transport applies its own egress policy on top of this.
pub fn is_local_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return false;
    }
    if host.chars().any(char::is_control) {
        return false;
    }
    if host.chars().any(char::is_whitespace) {
        return false;
    }
    if let Some(octets) = parse_ipv4(host) {
        return ipv4_is_local(&octets);
    }
    if host.contains(':') {
        return ipv6_is_local(host);
    }
    let lower = host.to_ascii_lowercase();
    if !lower.ends_with(".local") {
        return false;
    }
    lower.split('.').all(is_safe_dns_label) && lower.split('.').count() >= 2
}

fn parse_ipv4(host: &str) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in host.split('.') {
        if part.is_empty() || part.len() > 3 || count >= 4 {
            return None;
        }
        let mut value: u16 = 0;
        for byte in part.bytes() {
            if !byte.is_ascii_digit() {
                return None;
            }
            value = value
                .saturating_mul(10)
                .saturating_add(u16::from(byte.saturating_sub(b'0')));
        }
        if value > 255 {
            return None;
        }
        let slot = octets.get_mut(count)?;
        *slot = value as u8;
        count = count.saturating_add(1);
    }
    if count != 4 {
        return None;
    }
    Some(octets)
}

fn octet(octets: &[u8; 4], index: usize) -> u8 {
    octets.get(index).copied().unwrap_or(0)
}

fn ipv4_is_local(octets: &[u8; 4]) -> bool {
    let first = octet(octets, 0);
    let second = octet(octets, 1);
    first == 10
        || first == 127
        || (first == 172 && (16..=31).contains(&second))
        || (first == 192 && second == 168)
        || (first == 169 && second == 254)
}

fn ipv6_is_local(host: &str) -> bool {
    if !host
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() || byte == b':')
    {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "::1" {
        return true;
    }
    let Some(first) = lower.split(':').next() else {
        return false;
    };
    if first.len() != 4 {
        return false;
    }
    // fe80::/10 link-local and fc00::/7 unique local.
    first.starts_with("fe8")
        || first.starts_with("fe9")
        || first.starts_with("fea")
        || first.starts_with("feb")
        || first.starts_with("fc")
        || first.starts_with("fd")
}

fn is_safe_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Turns arbitrary text into one safe path segment.
///
/// The result is 1 to [`MAX_PATH_SEGMENT_LEN`] bytes of `[a-z0-9-]`, never starts or ends with
/// a dash, and can therefore never contain a slash, a dot segment or a traversal.
pub fn slugify_segment(input: &str) -> String {
    let mut out = String::with_capacity(MAX_PATH_SEGMENT_LEN);
    let mut pending_dash = false;
    for ch in input.chars() {
        if out.len() >= MAX_PATH_SEGMENT_LEN {
            break;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(lower);
        } else {
            pending_dash = true;
        }
    }
    if out.is_empty() {
        return "device".to_string();
    }
    out
}

/// Converts a millisecond timestamp into a UTC instant, refusing one no calendar can hold.
pub fn timestamp(millis: i64) -> Option<DateTime<Utc>> {
    DateTime::<Utc>::from_timestamp_millis(millis)
}

/// Derives a stable identifier from two values, so the same press always carries the same id.
///
/// This is a custom (version 8) identifier built from two independent FNV-1a passes; it is
/// deliberately not random, because a repeated report of the same press must deduplicate.
pub fn deterministic_uuid(seed: &str, number: i64) -> Uuid {
    let text = format!("{seed}:{number}");
    let mut first: u64 = 0xcbf2_9ce4_8422_2325;
    let mut second: u64 = 0x0000_0100_0000_01b3;
    for byte in text.bytes() {
        first ^= u64::from(byte);
        first = first.wrapping_mul(0x0000_0100_0000_01b3);
        second ^= u64::from(byte).wrapping_add(0x9e);
        second = second.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut bytes = [0u8; 16];
    for (index, byte) in first
        .to_be_bytes()
        .iter()
        .chain(second.to_be_bytes().iter())
        .enumerate()
    {
        if let Some(slot) = bytes.get_mut(index) {
            *slot = *byte;
        }
    }
    UuidBuilder::from_custom_bytes(bytes).into_uuid()
}

/// Path of the Network active-client table, relative to the console origin.
pub fn network_clients_path(site: &str, legacy: bool) -> Result<String, PolicyError> {
    if !is_valid_site(site) {
        return Err(PolicyError::InvalidSite);
    }
    if legacy {
        Ok(format!("/api/s/{site}/stat/sta"))
    } else {
        Ok(format!("/proxy/network/api/s/{site}/stat/sta"))
    }
}

/// Path of the Protect bootstrap snapshot, relative to the console origin.
pub fn protect_bootstrap_path() -> String {
    "/proxy/protect/api/bootstrap".to_string()
}

/// Path of the Protect updates socket, relative to the console origin.
pub fn protect_updates_path() -> String {
    "/proxy/protect/ws/updates".to_string()
}

/// One tracked person's presence state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceTrack {
    /// The client address being watched.
    pub mac: MacAddress,
    /// The person slug.
    pub person_slug: String,
    /// The path this person's Thing is mounted at.
    pub path: String,
    /// Whether the Thing has been mounted.
    pub mounted: bool,
    /// Whether the client is currently counted as home.
    pub present: bool,
    /// Whether this track has emitted an initial state.
    pub reported: bool,
    /// When the current unbroken run of sightings started.
    pub first_seen_ms: Option<i64>,
    /// When the client was last seen in the client table.
    pub last_seen_ms: Option<i64>,
    /// Whether the client was last reported wired.
    pub wired: Option<bool>,
}

/// The parts of a camera's status a change is detected on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CameraStatusKey {
    /// Whether the camera is connected.
    pub online: bool,
    /// Whether motion is detected.
    pub motion_detected: Option<bool>,
    /// Whether a smart detection is active.
    pub smart_detected: Option<bool>,
    /// When motion was last reported.
    pub last_motion_ms: Option<i64>,
    /// When the doorbell was last pressed.
    pub last_ring_ms: Option<i64>,
}

/// One tracked camera.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraTrack {
    /// The camera's identifier.
    pub id: String,
    /// The path this camera's Thing is mounted at.
    pub path: String,
    /// Whether the Thing has been mounted.
    pub mounted: bool,
    /// The camera's last reported state.
    pub fields: CameraFields,
    /// The status last emitted, so an unchanged status is not re-emitted.
    pub last_emitted: Option<CameraStatusKey>,
}

/// The whole reducer state: bounded, ordered and comparable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiState {
    scan: NetworkScan,
    console_path: String,
    console_mounted: bool,
    console_available: Option<bool>,
    console_failures: u32,
    people: BTreeMap<String, PresenceTrack>,
    cameras: BTreeMap<String, CameraTrack>,
    path_owners: BTreeMap<String, String>,
    recent_event_ids: VecDeque<String>,
    last_update_id: Option<String>,
    bootstrap_seen: bool,
    bootstrap_pending: bool,
    // Some(0) means retry is due, but camera data is still stale until a valid snapshot.
    protect_retry_ticks: Option<u8>,
    updates_open: bool,
}

impl UnifiState {
    /// Builds the initial state for `policy`: every tracked person exists, nothing is mounted.
    pub fn new(policy: &UnifiPolicy) -> Self {
        let console_path = format!("{}/{CONSOLE_SEGMENT}", policy.owned_prefix);
        let mut path_owners = BTreeMap::new();
        let mut people = BTreeMap::new();
        for tracked in &policy.tracked_clients {
            let path = format!(
                "{}/{PRESENCE_SEGMENT}/{}",
                policy.owned_prefix, tracked.person_slug
            );
            path_owners.insert(path.clone(), format!("person:{}", tracked.person_slug));
            people.insert(
                tracked.person_slug.clone(),
                PresenceTrack {
                    mac: tracked.mac,
                    person_slug: tracked.person_slug.clone(),
                    path,
                    mounted: false,
                    present: false,
                    reported: false,
                    first_seen_ms: None,
                    last_seen_ms: None,
                    wired: None,
                },
            );
        }
        path_owners.insert(console_path.clone(), CONSOLE_SEGMENT.to_string());
        Self {
            scan: NetworkScan::default(),
            console_path,
            console_mounted: false,
            console_available: None,
            console_failures: 0,
            people,
            cameras: BTreeMap::new(),
            path_owners,
            recent_event_ids: VecDeque::new(),
            last_update_id: None,
            bootstrap_seen: false,
            bootstrap_pending: false,
            protect_retry_ticks: None,
            updates_open: false,
        }
    }

    /// Path of the console Thing.
    pub fn console_path(&self) -> &str {
        &self.console_path
    }

    /// Whether the console is answering, when that has ever been established.
    pub fn console_available(&self) -> Option<bool> {
        self.console_available
    }

    /// Consecutive console failures so far.
    pub fn console_failures(&self) -> u32 {
        self.console_failures
    }

    /// Every tracked person, keyed by person slug.
    pub fn people(&self) -> &BTreeMap<String, PresenceTrack> {
        &self.people
    }

    /// Every tracked camera, keyed by camera identifier.
    pub fn cameras(&self) -> &BTreeMap<String, CameraTrack> {
        &self.cameras
    }

    /// Path of one person's Thing.
    pub fn path_for_person(&self, person_slug: &str) -> Option<&str> {
        self.people
            .get(person_slug)
            .map(|track| track.path.as_str())
    }

    /// Path of one camera's Thing.
    pub fn path_for_camera(&self, camera_id: &str) -> Option<&str> {
        self.cameras.get(camera_id).map(|track| track.path.as_str())
    }

    /// The updates resume cursor, when one is known.
    pub fn last_update_id(&self) -> Option<&str> {
        self.last_update_id.as_deref()
    }

    /// Whether the updates socket is currently open.
    pub fn updates_open(&self) -> bool {
        self.updates_open
    }

    /// Whether a bootstrap snapshot has been applied since the socket last closed.
    pub fn bootstrap_seen(&self) -> bool {
        self.bootstrap_seen
    }

    /// The bounded set of recently seen event identifiers.
    pub fn recent_event_ids(&self) -> &VecDeque<String> {
        &self.recent_event_ids
    }
}

/// Everything the outside world can hand the pure core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnifiInput {
    /// A periodic tick: plan the next requests and evaluate leave hysteresis.
    PollTick {
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// The body of a Network active-client response.
    NetworkBody {
        /// The raw response body.
        body: Vec<u8>,
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// A Network request failed.
    NetworkFailure {
        /// The caller's millisecond clock.
        at_ms: i64,
        /// Why it failed.
        kind: FailureKind,
    },
    /// The body of a Protect bootstrap response.
    ProtectBootstrapBody {
        /// The raw response body.
        body: Vec<u8>,
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// A Protect request failed.
    ProtectFailure {
        /// The caller's millisecond clock.
        at_ms: i64,
        /// Why it failed.
        kind: FailureKind,
    },
    /// One binary message from the updates socket.
    ProtectPacket {
        /// The raw message bytes.
        bytes: Vec<u8>,
        /// The caller's millisecond clock.
        at_ms: i64,
    },
    /// The updates socket opened or closed.
    ProtectStreamState {
        /// The caller's millisecond clock.
        at_ms: i64,
        /// Whether the socket is now open.
        open: bool,
    },
    /// A mount failed, so the path must stop being believed.
    Forget {
        /// The path that failed to mount.
        path: String,
    },
}

/// A fact this adapter publishes.
#[derive(Debug, Clone, PartialEq)]
pub enum UnifiFact {
    /// `presence@1` for one tracked person.
    Presence(PresenceState),
    /// `motion@1` for one camera.
    Motion(MotionEvent),
    /// `detection@1` for one camera.
    Detection(Detection),
    /// `doorbell.ring@1` for one camera.
    DoorbellRing(DoorbellRing),
    /// `camera.status@1` for one camera.
    CameraStatus(CameraStatus),
    /// `availability@1` for the console source.
    Availability(Availability),
}

/// Something the shell must do. Effects are data; the shell performs them in order.
#[derive(Debug, Clone, PartialEq)]
pub enum UnifiEffect {
    /// Mount a Thing at `path` publishing `schemas`.
    MountThing {
        /// The path to mount.
        path: String,
        /// The schemas the Thing publishes.
        schemas: Vec<UnifiSchema>,
    },
    /// Publish one fact at `path`.
    EmitFact {
        /// The path to publish at.
        path: String,
        /// The fact.
        fact: UnifiFact,
    },
    /// Perform one HTTPS `GET`.
    HttpGet {
        /// The request.
        request: UnifiRequest,
    },
    /// Open the Protect updates socket.
    OpenUpdates {
        /// The request, whose path and query become the socket URL.
        request: UnifiRequest,
    },
    /// Send one client action frame on the open updates socket.
    SendActionFrame {
        /// The frame bytes.
        bytes: Vec<u8>,
    },
}

impl fmt::Display for UnifiEffect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnifiEffect::MountThing { path, schemas } => {
                write!(formatter, "mount {path} ({} schemas)", schemas.len())
            }
            UnifiEffect::EmitFact { path, .. } => write!(formatter, "fact at {path}"),
            UnifiEffect::HttpGet { request } => write!(formatter, "get {}", request.path),
            UnifiEffect::OpenUpdates { request } => write!(formatter, "open {}", request.path),
            UnifiEffect::SendActionFrame { bytes } => {
                write!(formatter, "action frame ({} bytes)", bytes.len())
            }
        }
    }
}

fn mount(
    path: &str,
    mounted: &mut bool,
    schemas: Vec<UnifiSchema>,
    effects: &mut Vec<UnifiEffect>,
) {
    if *mounted {
        return;
    }
    effects.push(UnifiEffect::MountThing {
        path: path.to_string(),
        schemas,
    });
    *mounted = true;
}

fn ensure_console(next: &mut UnifiState, effects: &mut Vec<UnifiEffect>) {
    let path = next.console_path.clone();
    mount(
        &path,
        &mut next.console_mounted,
        vec![UnifiSchema::Availability],
        effects,
    );
}

fn console_ok(next: &mut UnifiState, effects: &mut Vec<UnifiEffect>) {
    next.console_failures = 0;
    if next.console_available == Some(true) {
        return;
    }
    next.console_available = Some(true);
    report_availability(next, effects);
}

// Network can keep answering while Protect refuses the same credentials.
// Keep that distinction visible until a fresh camera snapshot arrives.
fn report_availability(next: &mut UnifiState, effects: &mut Vec<UnifiEffect>) {
    let availability = if next.protect_retry_ticks.is_some() {
        Availability {
            status: "stale".to_string(),
            reason: Some("UniFi Protect refused the credential; retrying".to_string()),
        }
    } else {
        Availability::up()
    };
    ensure_console(next, effects);
    effects.push(UnifiEffect::EmitFact {
        path: next.console_path.clone(),
        fact: UnifiFact::Availability(availability),
    });
}

fn console_failed(next: &mut UnifiState, kind: FailureKind, effects: &mut Vec<UnifiEffect>) {
    next.console_failures = next.console_failures.saturating_add(1);
    if next.console_failures < AVAILABILITY_FAILURE_THRESHOLD {
        return;
    }
    if next.console_available == Some(false) {
        return;
    }
    next.console_available = Some(false);
    ensure_console(next, effects);
    effects.push(UnifiEffect::EmitFact {
        path: next.console_path.clone(),
        fact: UnifiFact::Availability(Availability::down(kind.reason())),
    });
}

fn ensure_people(next: &mut UnifiState, policy: &UnifiPolicy, effects: &mut Vec<UnifiEffect>) {
    for tracked in &policy.tracked_clients {
        if !next.people.contains_key(&tracked.person_slug) {
            let path = format!(
                "{}/{PRESENCE_SEGMENT}/{}",
                policy.owned_prefix, tracked.person_slug
            );
            next.path_owners
                .insert(path.clone(), format!("person:{}", tracked.person_slug));
            next.people.insert(
                tracked.person_slug.clone(),
                PresenceTrack {
                    mac: tracked.mac,
                    person_slug: tracked.person_slug.clone(),
                    path,
                    mounted: false,
                    present: false,
                    reported: false,
                    first_seen_ms: None,
                    last_seen_ms: None,
                    wired: None,
                },
            );
        }
        if let Some(track) = next.people.get_mut(&tracked.person_slug) {
            let path = track.path.clone();
            mount(
                &path,
                &mut track.mounted,
                vec![UnifiSchema::Presence],
                effects,
            );
        }
    }
}

fn emit_presence(track: &mut PresenceTrack, at_ms: i64, effects: &mut Vec<UnifiEffect>) {
    let state = if track.present { "home" } else { "away" };
    if !is_valid_presence_state(state) {
        return;
    }
    let Some(updated_at) = timestamp(at_ms) else {
        return;
    };
    track.reported = true;
    let age_ms = track
        .last_seen_ms
        .map(|last| at_ms.saturating_sub(last))
        .unwrap_or(0);
    let age_secs = age_ms.checked_div(1_000).unwrap_or(0) as f64;
    let detail = track.wired.map(|wired| {
        if wired {
            "wired".to_string()
        } else {
            "wireless".to_string()
        }
    });
    let source = PresenceSourceContribution {
        source_id: format!("unifi:{}", track.mac.to_canonical()),
        kind: PresenceSourceKind::Wifi,
        reported_state: state.to_string(),
        effective_weight: PRESENCE_CONFIDENCE,
        age_secs,
        detail,
    };
    let payload = PresenceState {
        state: state.to_string(),
        zone: None,
        room: None,
        confidence: PRESENCE_CONFIDENCE,
        sources: vec![source],
        updated_at,
    }
    .clamped();
    effects.push(UnifiEffect::EmitFact {
        path: track.path.clone(),
        fact: UnifiFact::Presence(payload),
    });
}

fn evaluate_presence(
    next: &mut UnifiState,
    policy: &UnifiPolicy,
    at_ms: i64,
    table: &ClientTable,
    effects: &mut Vec<UnifiEffect>,
) {
    ensure_people(next, policy, effects);

    for track in next.people.values_mut() {
        match table.get(&track.mac) {
            Some(row) => {
                track.last_seen_ms = Some(at_ms);
                track.wired = row.wired;
                if !track.present {
                    let first = track.first_seen_ms.unwrap_or(at_ms);
                    track.first_seen_ms = Some(first);
                    if at_ms.saturating_sub(first) >= policy.join_confirm_ms {
                        track.present = true;
                        track.first_seen_ms = None;
                        emit_presence(track, at_ms, effects);
                    }
                }
            }
            None => {
                if track.present {
                    let last = track.last_seen_ms.unwrap_or(at_ms);
                    if at_ms.saturating_sub(last) >= policy.leave_after_ms {
                        track.present = false;
                        emit_presence(track, at_ms, effects);
                    }
                } else {
                    track.first_seen_ms = None;
                    if !track.reported {
                        emit_presence(track, at_ms, effects);
                    }
                }
            }
        }
    }
}

fn camera_status_key(fields: &CameraFields) -> CameraStatusKey {
    CameraStatusKey {
        // A camera the console just described is reported as connected unless it said
        // otherwise; an unreported state is never reported as disconnected.
        online: fields.online.unwrap_or(true),
        motion_detected: fields.motion_detected,
        smart_detected: fields.smart_detected,
        last_motion_ms: fields.last_motion_ms,
        last_ring_ms: fields.last_ring_ms,
    }
}

fn emit_camera_status(track: &mut CameraTrack, at_ms: i64, effects: &mut Vec<UnifiEffect>) {
    let key = camera_status_key(&track.fields);
    if track.last_emitted == Some(key) {
        return;
    }
    let Some(updated_at) = timestamp(at_ms) else {
        return;
    };
    track.last_emitted = Some(key);
    let payload = CameraStatus {
        online: key.online,
        motion_detected: key.motion_detected,
        smart_detected: key.smart_detected,
        last_motion_at: track.fields.last_motion_ms.and_then(timestamp),
        last_ring_at: track.fields.last_ring_ms.and_then(timestamp),
        updated_at,
    };
    effects.push(UnifiEffect::EmitFact {
        path: track.path.clone(),
        fact: UnifiFact::CameraStatus(payload),
    });
}

fn short_id(id: &str) -> String {
    let mut out = String::with_capacity(6);
    for ch in id.chars() {
        if out.len() >= 6 {
            break;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            out.push(lower);
        }
    }
    if out.is_empty() {
        return "id".to_string();
    }
    out
}

fn assign_camera_path(
    next: &UnifiState,
    policy: &UnifiPolicy,
    id: &str,
    name: Option<&str>,
) -> Option<String> {
    let base = slugify_segment(name.unwrap_or(id));
    for attempt in 0..MAX_SLUG_COLLISION_ATTEMPTS {
        let segment = if attempt == 0 {
            base.clone()
        } else {
            format!("{base}-{}-{attempt}", short_id(id))
        };
        let candidate = format!("{}/{CAMERA_SEGMENT}/{segment}", policy.owned_prefix);
        match next.path_owners.get(&candidate) {
            None => return Some(candidate),
            Some(owner) if owner == id => return Some(candidate),
            Some(_) => continue,
        }
    }
    None
}

fn upsert_camera(
    next: &mut UnifiState,
    policy: &UnifiPolicy,
    id: &str,
    name: Option<&str>,
    effects: &mut Vec<UnifiEffect>,
) -> Option<String> {
    if let Some(track) = next.cameras.get(id) {
        return Some(track.path.clone());
    }
    if next.cameras.len() >= MAX_CAMERAS {
        return None;
    }
    let path = assign_camera_path(next, policy, id, name)?;
    next.path_owners.insert(path.clone(), id.to_string());
    next.cameras.insert(
        id.to_string(),
        CameraTrack {
            id: id.to_string(),
            path: path.clone(),
            mounted: false,
            fields: CameraFields::default(),
            last_emitted: None,
        },
    );
    let track = next.cameras.get_mut(id)?;
    mount(
        &path,
        &mut track.mounted,
        if policy.integration_api {
            vec![UnifiSchema::CameraStatus]
        } else {
            vec![
                UnifiSchema::Motion,
                UnifiSchema::Detection,
                UnifiSchema::DoorbellRing,
                UnifiSchema::CameraStatus,
            ]
        },
        effects,
    );
    Some(path)
}

fn apply_camera_fields(
    track: &mut CameraTrack,
    update: CameraFields,
    at_ms: i64,
    from_snapshot: bool,
    effects: &mut Vec<UnifiEffect>,
) {
    if update.name.is_some() {
        track.fields.name = update.name;
    }
    if update.online.is_some() {
        track.fields.online = update.online;
    }
    if update.smart_detected.is_some() {
        track.fields.smart_detected = update.smart_detected;
    }
    if !update.smart_detect_types.is_empty() {
        track.fields.smart_detect_types = update.smart_detect_types;
    }

    let motion_advanced = update.last_motion_ms.is_some_and(|millis| {
        track
            .fields
            .last_motion_ms
            .is_none_or(|known| millis > known)
    });
    let ring_advanced = update
        .last_ring_ms
        .is_some_and(|millis| track.fields.last_ring_ms.is_none_or(|known| millis > known));
    if let Some(millis) = update.last_motion_ms {
        if motion_advanced {
            track.fields.last_motion_ms = Some(millis);
        }
    }
    if let Some(millis) = update.last_ring_ms {
        if ring_advanced {
            track.fields.last_ring_ms = Some(millis);
        }
    }

    match update.motion_detected {
        Some(detected) => {
            if track.fields.motion_detected != Some(detected) {
                track.fields.motion_detected = Some(detected);
                effects.push(UnifiEffect::EmitFact {
                    path: track.path.clone(),
                    fact: UnifiFact::Motion(MotionEvent { detected }),
                });
            }
        }
        // A camera update that only advances `lastMotion` is the timelier motion signal a
        // console sends, so it is honoured — but only as "motion is happening now", never as
        // "motion has cleared", which that field cannot express.
        None if motion_advanced && !from_snapshot => {
            track.fields.motion_detected = Some(true);
            effects.push(UnifiEffect::EmitFact {
                path: track.path.clone(),
                fact: UnifiFact::Motion(MotionEvent { detected: true }),
            });
        }
        None => {}
    }

    // A snapshot may carry an old press; replaying it as a new ring would be a false alarm.
    if ring_advanced && !from_snapshot {
        if let Some(millis) = update.last_ring_ms {
            if let Some(pressed_at) = timestamp(millis).or_else(|| timestamp(at_ms)) {
                let ring = DoorbellRing {
                    ring_id: deterministic_uuid(&track.id, millis),
                    button: None,
                    pressed_at,
                };
                if ring.validate().is_ok() {
                    effects.push(UnifiEffect::EmitFact {
                        path: track.path.clone(),
                        fact: UnifiFact::DoorbellRing(ring),
                    });
                }
            }
        }
    }

    emit_camera_status(track, at_ms, effects);
}

fn apply_bootstrap(
    next: &mut UnifiState,
    policy: &UnifiPolicy,
    bootstrap: ProtectBootstrap,
    at_ms: i64,
    effects: &mut Vec<UnifiEffect>,
) {
    next.bootstrap_seen = !policy.integration_api;
    next.bootstrap_pending = false;
    if let Some(cursor) = bootstrap.last_update_id {
        next.last_update_id = Some(cursor);
    }
    for camera in bootstrap.cameras {
        if upsert_camera(
            next,
            policy,
            &camera.id,
            camera.fields.name.as_deref(),
            effects,
        )
        .is_none()
        {
            continue;
        }
        if let Some(track) = next.cameras.get_mut(&camera.id) {
            apply_camera_fields(track, camera.fields, at_ms, true, effects);
        }
    }
    if !policy.integration_api {
        push_open_updates(next, policy, effects);
    }
}

fn push_open_updates(next: &UnifiState, policy: &UnifiPolicy, effects: &mut Vec<UnifiEffect>) {
    let mut query = Vec::new();
    if let Some(cursor) = next.last_update_id.as_ref() {
        query.push(("lastUpdateId".to_string(), cursor.clone()));
    }
    effects.push(UnifiEffect::OpenUpdates {
        request: UnifiRequest {
            purpose: RequestPurpose::ProtectUpdates,
            path: protect_updates_path(),
            query,
        },
    });
    if !policy.subscribe_items.is_empty() {
        if let Ok(bytes) = encode_subscribe_packet(&policy.subscribe_items) {
            effects.push(UnifiEffect::SendActionFrame { bytes });
        }
    }
}

fn apply_camera_packet(
    next: &mut UnifiState,
    policy: &UnifiPolicy,
    packet: &UpdatePacket,
    at_ms: i64,
    effects: &mut Vec<UnifiEffect>,
) {
    let PayloadFrame::Json(value) = &packet.payload else {
        return;
    };
    let Ok(update) = parse_camera_update(value) else {
        return;
    };
    let camera_id = packet.action.id.clone();
    if !is_valid_id(&camera_id) {
        return;
    }
    if upsert_camera(next, policy, &camera_id, update.name.as_deref(), effects).is_none() {
        return;
    }
    if let Some(track) = next.cameras.get_mut(&camera_id) {
        apply_camera_fields(track, update, at_ms, false, effects);
    }
}

fn apply_event_add(
    next: &mut UnifiState,
    policy: &UnifiPolicy,
    packet: &UpdatePacket,
    at_ms: i64,
    effects: &mut Vec<UnifiEffect>,
) {
    let PayloadFrame::Json(value) = &packet.payload else {
        return;
    };
    let Ok(item) = parse_event_item(value) else {
        return;
    };
    let Some(camera_id) = item.camera_id.clone() else {
        return;
    };

    let event_id = item.id.clone().unwrap_or_else(|| packet.action.id.clone());
    if next.recent_event_ids.iter().any(|seen| *seen == event_id) {
        return;
    }
    next.recent_event_ids.push_back(event_id);
    while next.recent_event_ids.len() > MAX_RECENT_EVENT_IDS {
        next.recent_event_ids.pop_front();
    }

    let Some(event_type) = item.event_type.as_deref() else {
        return;
    };
    if !event_type.starts_with("smartDetect") {
        // Motion and ring events also arrive on this list, but the camera update path reports
        // both sooner and without the event-list lag, so they are not emitted twice.
        return;
    }

    if upsert_camera(next, policy, &camera_id, None, effects).is_none() {
        return;
    }
    let Some(path) = next.path_for_camera(&camera_id).map(str::to_string) else {
        return;
    };
    let Some(observed_at) = item
        .start_ms
        .and_then(timestamp)
        .or_else(|| timestamp(at_ms))
    else {
        return;
    };
    let zone = item.zone.clone().filter(|zone| is_valid_label(zone));
    let confidence = item
        .score
        .filter(|score| (0.0..=1.0).contains(score))
        .unwrap_or(UNSCORED_DETECTION_CONFIDENCE);

    for token in &item.smart_detect_types {
        let Some(kind) = smart_kind(token) else {
            continue;
        };
        let detection = Detection {
            // `detection@1` spells the animal class `pet`.
            kind: match kind {
                SmartKind::Person => DetectionKind::Person,
                SmartKind::Vehicle => DetectionKind::Vehicle,
                SmartKind::Package => DetectionKind::Package,
                SmartKind::Animal => DetectionKind::Pet,
            },
            confidence,
            bbox: None,
            zone: zone.clone(),
            observed_at,
        };
        if detection.validate().is_err() {
            continue;
        }
        effects.push(UnifiEffect::EmitFact {
            path: path.clone(),
            fact: UnifiFact::Detection(detection),
        });
    }
}

fn apply_packet(
    next: &mut UnifiState,
    policy: &UnifiPolicy,
    bytes: &[u8],
    at_ms: i64,
    effects: &mut Vec<UnifiEffect>,
) {
    let Ok(packet) = decode_update_packet(bytes) else {
        return;
    };
    if let Some(cursor) = packet.action.new_update_id.as_ref() {
        next.last_update_id = Some(cursor.clone());
    }
    match (
        packet.action.model_key.as_str(),
        packet.action.action.as_str(),
    ) {
        ("camera", "update") | ("camera", "add") => {
            apply_camera_packet(next, policy, &packet, at_ms, effects);
        }
        ("event", "add") => apply_event_add(next, policy, &packet, at_ms, effects),
        _ => {}
    }
}

fn plan_network(next: &UnifiState, policy: &UnifiPolicy, effects: &mut Vec<UnifiEffect>) {
    let (path, query) = if policy.integration_api {
        let sites = "/proxy/network/integration/v1/sites";
        let path = match next.scan.site_id {
            Some(id) => format!("{sites}/{id}/clients"),
            None => sites.to_string(),
        };
        (path, vec![("offset".into(), next.scan.offset.to_string()), ("limit".into(), "200".into())])
    } else if let Ok(path) = network_clients_path(&policy.site, policy.legacy_network_api) {
        (path, Vec::new())
    } else {
        return;
    };
    effects.push(UnifiEffect::HttpGet {
        request: UnifiRequest { purpose: RequestPurpose::NetworkClients, path, query },
    });
}

fn plan_poll(next: &mut UnifiState, policy: &UnifiPolicy, effects: &mut Vec<UnifiEffect>) {
    if policy.network_enabled {
        plan_network(next, policy, effects);
    }
    if let Some(remaining) = next.protect_retry_ticks.and_then(|ticks| ticks.checked_sub(1)) {
        next.protect_retry_ticks = Some(remaining);
        return;
    }
    if policy.protect_enabled
        && !next.updates_open
        && !next.bootstrap_seen
        && !next.bootstrap_pending
    {
        next.bootstrap_pending = true;
        effects.push(UnifiEffect::HttpGet {
            request: UnifiRequest {
                purpose: RequestPurpose::ProtectBootstrap,
                path: if policy.integration_api { "/proxy/protect/integration/v1/cameras".into() } else { protect_bootstrap_path() },
                query: Vec::new(),
            },
        });
    }
}

fn forget(next: &mut UnifiState, path: &str) {
    next.path_owners.remove(path);
    next.people.retain(|_, track| track.path != path);
    next.cameras.retain(|_, track| track.path != path);
    if next.console_path == path {
        next.console_mounted = false;
    }
}

/// The pure step: `(state, policy, input) -> (state, effects)`.
///
/// Nothing here reads a clock, opens a connection or mutates anything the caller can see; the
/// returned state is a value, and the caller's state is untouched.
pub fn reduce(
    state: &UnifiState,
    policy: &UnifiPolicy,
    input: UnifiInput,
) -> (UnifiState, Vec<UnifiEffect>) {
    let mut next = state.clone();
    let mut effects = Vec::new();

    match input {
        UnifiInput::PollTick { .. } => {
            plan_poll(&mut next, policy, &mut effects);
            ensure_people(&mut next, policy, &mut effects);
        }
        UnifiInput::NetworkBody { body, at_ms } => {
            let table = if body.len() > MAX_BODY_BYTES {
                Err(NetworkError::InvalidField)
            } else if policy.integration_api {
                next.scan.accept(&body, &policy.site)
            } else {
                parse_client_table(&body).map(Some)
            };
            match table {
                Ok(None) => plan_network(&next, policy, &mut effects),
                Ok(Some(table)) => {
                    console_ok(&mut next, &mut effects);
                    evaluate_presence(&mut next, policy, at_ms, &table, &mut effects);
                }
                Err(_) => {
                    next.scan = NetworkScan::default();
                    console_failed(&mut next, FailureKind::Payload, &mut effects);
                }
            }
        }
        UnifiInput::NetworkFailure { kind, .. } => {
            next.scan = NetworkScan::default();
            console_failed(&mut next, kind, &mut effects);
        }
        UnifiInput::ProtectBootstrapBody { body, at_ms } => {
            let snapshot = (body.len() <= MAX_BODY_BYTES)
                .then(|| parse_snapshot(&body, policy.integration_api).ok()).flatten();
            if let Some(bootstrap) = snapshot {
                let recovered = next.protect_retry_ticks.take().is_some();
                if recovered && next.console_available == Some(true) {
                    report_availability(&mut next, &mut effects);
                }
                if !policy.network_enabled {
                    console_ok(&mut next, &mut effects);
                }
                apply_bootstrap(&mut next, policy, bootstrap, at_ms, &mut effects);
            } else {
                next.bootstrap_pending = false;
                if !policy.network_enabled {
                    console_failed(&mut next, FailureKind::Payload, &mut effects);
                }
            }
        }
        UnifiInput::ProtectFailure { kind, .. } => {
            next.bootstrap_pending = false;
            // A failed updates handshake also requires a new bootstrap.
            next.bootstrap_seen = false;
            next.updates_open = false;
            if !policy.network_enabled {
                console_failed(&mut next, kind, &mut effects);
            }
            if kind == FailureKind::Unauthorized {
                let first = next
                    .protect_retry_ticks
                    .replace(PROTECT_AUTH_COOLDOWN)
                    .is_none();
                if first && next.console_available != Some(false) {
                    report_availability(&mut next, &mut effects);
                }
            }
        }
        UnifiInput::ProtectPacket { bytes, at_ms } => {
            apply_packet(&mut next, policy, &bytes, at_ms, &mut effects);
        }
        UnifiInput::ProtectStreamState { open, .. } => {
            next.updates_open = open;
            if !open {
                // A fresh snapshot is taken before the socket is reopened, so a camera added
                // while this adapter was disconnected is still discovered.
                next.bootstrap_seen = false;
            }
        }
        UnifiInput::Forget { path } => forget(&mut next, &path),
    }

    (next, effects)
}

/// An owned reducer: the policy, the current state, and one pure step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiReducer {
    policy: UnifiPolicy,
    state: UnifiState,
}

impl UnifiReducer {
    /// Builds a reducer for `policy` and its initial state.
    pub fn new(policy: UnifiPolicy) -> Self {
        let state = UnifiState::new(&policy);
        Self { policy, state }
    }

    /// Applies one input and returns the effects it implies.
    pub fn reduce(&mut self, input: UnifiInput) -> Vec<UnifiEffect> {
        let (next, effects) = reduce(&self.state, &self.policy, input);
        self.state = next;
        effects
    }

    /// The current state.
    pub fn state(&self) -> &UnifiState {
        &self.state
    }

    /// The policy this reducer decides with.
    pub fn policy(&self) -> &UnifiPolicy {
        &self.policy
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{encode_update_packet, ActionFrame};
    use serde_json::json;

    fn mac(text: &str) -> MacAddress {
        MacAddress::parse(text).expect("test MAC parses")
    }

    fn policy() -> UnifiPolicy {
        UnifiPolicy::new("/unifi").with_tracked_client(mac("aa:bb:cc:dd:ee:ff"), "ada")
    }

    fn client_body(mac: &str) -> Vec<u8> {
        json!({ "meta": { "rc": "ok" }, "data": [{ "mac": mac, "is_wired": false }] })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn a_policy_is_refused_when_it_could_build_a_bad_path() {
        assert_eq!(
            UnifiPolicy::new("unifi").validate(),
            Err(PolicyError::InvalidPrefix)
        );
        assert_eq!(
            UnifiPolicy::new("/unifi/").validate(),
            Err(PolicyError::InvalidPrefix)
        );
        assert_eq!(
            UnifiPolicy::new("/Unifi").validate(),
            Err(PolicyError::InvalidPrefix)
        );
        assert_eq!(
            UnifiPolicy::new("/unifi").with_site("bad/site").validate(),
            Err(PolicyError::InvalidSite)
        );
        assert_eq!(
            UnifiPolicy::new("/unifi")
                .with_network(false)
                .with_protect(false)
                .validate(),
            Err(PolicyError::NothingEnabled)
        );
        assert_eq!(
            policy()
                .with_tracked_client(mac("aa:bb:cc:dd:ee:ff"), "bob")
                .validate(),
            Err(PolicyError::InvalidTrackedClients {
                limit: MAX_TRACKED_CLIENTS
            })
        );
        assert_eq!(
            policy()
                .with_tracked_client(mac("11:22:33:44:55:66"), "Ada")
                .validate(),
            Err(PolicyError::InvalidPersonSlug)
        );
        assert_eq!(
            policy().with_hysteresis(-1, 0).validate(),
            Err(PolicyError::InvalidHysteresis {
                limit: MAX_HYSTERESIS_MS
            })
        );
        assert_eq!(
            policy().with_subscribe_items(["bad item"]).validate(),
            Err(PolicyError::InvalidSubscribeItem)
        );
        assert!(policy().validate().is_ok());
    }

    #[test]
    fn a_person_becomes_home_only_after_the_join_window() {
        let mut reducer = UnifiReducer::new(policy());
        let first = reducer.reduce(UnifiInput::NetworkBody {
            body: client_body("aa:bb:cc:dd:ee:ff"),
            at_ms: 1_000,
        });
        assert!(
            !first.iter().any(|effect| matches!(
                effect,
                UnifiEffect::EmitFact {
                    fact: UnifiFact::Presence(_),
                    ..
                }
            )),
            "one sighting inside the join window emits no presence"
        );
        let second = reducer.reduce(UnifiInput::NetworkBody {
            body: client_body("aa:bb:cc:dd:ee:ff"),
            at_ms: 7_000,
        });
        let fact = second
            .iter()
            .find_map(|effect| match effect {
                UnifiEffect::EmitFact {
                    fact: UnifiFact::Presence(state),
                    ..
                } => Some(state.clone()),
                _ => None,
            })
            .expect("a presence fact once the window has passed");
        assert_eq!(fact.state, "home");
        assert_eq!(fact.sources.len(), 1);
        assert_eq!(fact.sources[0].source_id, "unifi:aa:bb:cc:dd:ee:ff");
        assert_eq!(fact.sources[0].kind, PresenceSourceKind::Wifi);
    }

    #[test]
    fn a_person_becomes_away_only_after_the_leave_window() {
        let mut reducer = UnifiReducer::new(policy().with_hysteresis(0, 1_000));
        reducer.reduce(UnifiInput::NetworkBody {
            body: client_body("aa:bb:cc:dd:ee:ff"),
            at_ms: 1_000,
        });
        let early = reducer.reduce(UnifiInput::NetworkBody {
            body: client_body("11:22:33:44:55:66"),
            at_ms: 1_500,
        });
        assert!(early
            .iter()
            .all(|effect| !matches!(effect, UnifiEffect::EmitFact { .. })));
        let late = reducer.reduce(UnifiInput::NetworkBody {
            body: client_body("11:22:33:44:55:66"),
            at_ms: 2_500,
        });
        let state = late
            .iter()
            .find_map(|effect| match effect {
                UnifiEffect::EmitFact {
                    fact: UnifiFact::Presence(state),
                    ..
                } => Some(state.state.clone()),
                _ => None,
            })
            .expect("an away fact");
        assert_eq!(state, "away");
    }

    #[test]
    fn an_outage_never_turns_into_a_false_away() {
        let mut reducer = UnifiReducer::new(policy().with_hysteresis(0, 1_000));
        reducer.reduce(UnifiInput::NetworkBody {
            body: client_body("aa:bb:cc:dd:ee:ff"),
            at_ms: 1_000,
        });
        for _ in 0..AVAILABILITY_FAILURE_THRESHOLD {
            reducer.reduce(UnifiInput::NetworkFailure {
                at_ms: 2_000,
                kind: FailureKind::Unreachable,
            });
        }
        assert_eq!(reducer.state().console_available(), Some(false));
        let effects = reducer.reduce(UnifiInput::PollTick { at_ms: 900_000 });
        assert!(
            !effects.iter().any(|effect| matches!(
                effect,
                UnifiEffect::EmitFact {
                    fact: UnifiFact::Presence(_),
                    ..
                }
            )),
            "no presence change while the console is down"
        );
    }

    #[test]
    fn transient_protect_refusal_cools_down_and_recovers_while_network_stays_up() {
        let mut reducer = UnifiReducer::new(policy());
        let bootstrap = |effects: &[UnifiEffect]| {
            effects.iter().any(|effect| matches!(
                effect,
                UnifiEffect::HttpGet { request } if request.purpose == RequestPurpose::ProtectBootstrap
            ))
        };
        let network = |at_ms| UnifiInput::NetworkBody {
            body: client_body("aa:bb:cc:dd:ee:ff"),
            at_ms,
        };
        assert!(bootstrap(
            &reducer.reduce(UnifiInput::PollTick { at_ms: 0 })
        ));
        reducer.reduce(network(1));
        let refused = reducer.reduce(UnifiInput::ProtectFailure {
            at_ms: 2,
            kind: FailureKind::Unauthorized,
        });
        for at_ms in 3..=4 {
            let tick = reducer.reduce(UnifiInput::PollTick { at_ms });
            assert!(!bootstrap(&tick));
            assert!(tick.iter().any(|effect| matches!(
                effect, UnifiEffect::HttpGet { request } if request.purpose == RequestPurpose::NetworkClients
            )));
            assert!(
                !reducer.reduce(network(at_ms)).iter().any(|effect| matches!(
                    effect,
                    UnifiEffect::EmitFact {
                        fact: UnifiFact::Availability(_),
                        ..
                    }
                ))
            );
        }
        assert!(bootstrap(
            &reducer.reduce(UnifiInput::PollTick { at_ms: 5 })
        ));
        assert!(refused.iter().any(|effect| matches!(
            effect, UnifiEffect::EmitFact { fact: UnifiFact::Availability(a), .. }
                if a.status == "stale" && a.reason.as_deref().is_some_and(|s| s.contains("Protect"))
        )));
        let recovered = reducer.reduce(UnifiInput::ProtectBootstrapBody {
            body: br#"{"cameras":[{"id":"cam","name":"Porch","state":1}]}"#.to_vec(),
            at_ms: 6,
        });
        assert!(recovered
            .iter()
            .any(|e| matches!(e, UnifiEffect::OpenUpdates { .. })));
        assert!(recovered.iter().any(|effect| matches!(
            effect, UnifiEffect::EmitFact { fact: UnifiFact::Availability(a), .. } if a.status == "up"
        )));
        assert_eq!(
            reducer.state().path_for_camera("cam"),
            Some("/unifi/cameras/porch")
        );
        assert!(!bootstrap(
            &reducer.reduce(UnifiInput::PollTick { at_ms: 7 })
        ));
    }

    #[test]
    fn a_bootstrap_mounts_cameras_and_opens_the_socket_once() {
        let mut reducer = UnifiReducer::new(policy());
        let effects = reducer.reduce(UnifiInput::PollTick { at_ms: 1_000 });
        assert!(effects.iter().any(|effect| matches!(
            effect,
            UnifiEffect::HttpGet { request } if request.purpose == RequestPurpose::ProtectBootstrap
        )));

        let body = json!({
            "lastUpdateId": "cursor-1",
            "cameras": [{ "id": "camera-1", "name": "Front Door", "state": 1 }]
        })
        .to_string()
        .into_bytes();
        let effects = reducer.reduce(UnifiInput::ProtectBootstrapBody { body, at_ms: 2_000 });
        assert!(effects
            .iter()
            .any(|effect| matches!(effect, UnifiEffect::MountThing { .. })));
        let open = effects
            .iter()
            .find_map(|effect| match effect {
                UnifiEffect::OpenUpdates { request } => Some(request.clone()),
                _ => None,
            })
            .expect("the updates socket is opened");
        assert_eq!(
            open.query,
            vec![("lastUpdateId".to_string(), "cursor-1".to_string())]
        );
        assert_eq!(
            reducer.state().path_for_camera("camera-1"),
            Some("/unifi/cameras/front-door")
        );

        reducer.reduce(UnifiInput::ProtectStreamState {
            at_ms: 2_100,
            open: true,
        });
        let effects = reducer.reduce(UnifiInput::PollTick { at_ms: 3_000 });
        let reopened = effects.iter().any(|effect| match effect {
            UnifiEffect::OpenUpdates { .. } => true,
            UnifiEffect::HttpGet { request } => request.purpose == RequestPurpose::ProtectBootstrap,
            _ => false,
        });
        assert!(
            !reopened,
            "no second bootstrap or socket while the first is open"
        );
    }

    #[test]
    fn a_camera_update_emits_motion_and_a_ring_but_never_replays_a_snapshot_ring() {
        let mut reducer = UnifiReducer::new(policy());
        let body = json!({
            "lastUpdateId": "cursor-1",
            "cameras": [{
                "id": "camera-1",
                "name": "Front Door",
                "state": 1,
                "lastRing": 1_600_000_000_000i64
            }]
        })
        .to_string()
        .into_bytes();
        let snapshot = reducer.reduce(UnifiInput::ProtectBootstrapBody { body, at_ms: 2_000 });
        assert!(
            !snapshot.iter().any(|effect| matches!(
                effect,
                UnifiEffect::EmitFact {
                    fact: UnifiFact::DoorbellRing(_),
                    ..
                }
            )),
            "a ring in a snapshot is history, not a new press"
        );

        let packet = encode_update_packet(
            &ActionFrame::new("update", "camera-1", "camera"),
            &PayloadFrame::Json(json!({
                "isMotionDetected": true,
                "lastRing": 1_700_000_000_000i64
            })),
        )
        .expect("encodes");
        let effects = reducer.reduce(UnifiInput::ProtectPacket {
            bytes: packet.clone(),
            at_ms: 3_000,
        });
        assert!(effects.iter().any(|effect| matches!(
            effect,
            UnifiEffect::EmitFact {
                fact: UnifiFact::Motion(MotionEvent { detected: true }),
                ..
            }
        )));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            UnifiEffect::EmitFact {
                fact: UnifiFact::DoorbellRing(_),
                ..
            }
        )));

        // The same packet again is not a second press: `lastRing` has not advanced.
        let repeat = reducer.reduce(UnifiInput::ProtectPacket {
            bytes: packet,
            at_ms: 3_100,
        });
        assert!(!repeat.iter().any(|effect| matches!(
            effect,
            UnifiEffect::EmitFact {
                fact: UnifiFact::DoorbellRing(_),
                ..
            }
        )));
    }

    #[test]
    fn a_smart_detection_event_becomes_a_detection_and_deduplicates() {
        let mut reducer = UnifiReducer::new(policy());
        let packet = encode_update_packet(
            &ActionFrame::new("add", "event-1", "event"),
            &PayloadFrame::Json(json!({
                "id": "event-1",
                "type": "smartDetectZone",
                "camera": "camera-1",
                "start": 1_700_000_000_000i64,
                "score": 0.75,
                "smartDetectTypes": ["person", "animal", "face"]
            })),
        )
        .expect("encodes");

        let effects = reducer.reduce(UnifiInput::ProtectPacket {
            bytes: packet.clone(),
            at_ms: 3_000,
        });
        let kinds: Vec<DetectionKind> = effects
            .iter()
            .filter_map(|effect| match effect {
                UnifiEffect::EmitFact {
                    fact: UnifiFact::Detection(detection),
                    ..
                } => Some(detection.kind),
                _ => None,
            })
            .collect();
        assert_eq!(kinds, vec![DetectionKind::Person, DetectionKind::Pet]);

        let repeat = reducer.reduce(UnifiInput::ProtectPacket {
            bytes: packet,
            at_ms: 3_100,
        });
        assert!(!repeat.iter().any(|effect| matches!(
            effect,
            UnifiEffect::EmitFact {
                fact: UnifiFact::Detection(_),
                ..
            }
        )));
    }

    #[test]
    fn unparseable_packets_and_hostile_bodies_never_produce_a_fact() {
        let mut reducer = UnifiReducer::new(policy());
        for bytes in [vec![], vec![0xff; 32], vec![1, 2, 3]] {
            let effects = reducer.reduce(UnifiInput::ProtectPacket {
                bytes,
                at_ms: 1_000,
            });
            assert!(effects.is_empty());
        }
        let effects = reducer.reduce(UnifiInput::NetworkBody {
            body: b"not json".to_vec(),
            at_ms: 1_000,
        });
        assert!(effects.is_empty());
        assert_eq!(reducer.state().console_failures(), 1);
    }

    #[test]
    fn hostile_labels_never_reach_a_path() {
        let long = "x".repeat(4_096);
        for hostile in [
            "../../etc/passwd",
            "/absolute",
            "a/b/c",
            "..",
            ".",
            "nul\u{0}byte",
            "percent%2f",
            "space separated",
            "💡💡",
            long.as_str(),
        ] {
            let mut reducer = UnifiReducer::new(policy());
            let body = json!({
                "lastUpdateId": "cursor",
                "cameras": [{ "id": "camera-1", "name": hostile }]
            })
            .to_string()
            .into_bytes();
            reducer.reduce(UnifiInput::ProtectBootstrapBody { body, at_ms: 1_000 });
            let path = reducer
                .state()
                .path_for_camera("camera-1")
                .expect("a camera path")
                .to_string();
            assert!(path.starts_with("/unifi/cameras/"), "{hostile:?} -> {path}");
            let segment = path.trim_start_matches("/unifi/cameras/");
            assert!(!segment.is_empty(), "{hostile:?}");
            assert!(
                segment
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '-'),
                "{hostile:?} -> {segment:?}"
            );
            assert!(!path.contains(".."), "{hostile:?}");
            assert!(!path.contains("//"), "{hostile:?}");
        }
    }

    #[test]
    fn only_local_console_hosts_are_permitted() {
        for good in [
            "192.168.1.1",
            "10.0.0.4",
            "172.16.9.9",
            "172.31.255.255",
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fe80::1",
            "fd00::5",
            "unifi.local",
            "UNIFI.LOCAL",
        ] {
            assert!(is_local_host(good), "{good:?} must be permitted");
        }
        for bad in [
            "8.8.8.8",
            "1.1.1.1",
            "203.0.113.9",
            "172.32.0.1",
            "192.169.0.1",
            "2001:db8::1",
            "example.com",
            "unifi.local.evil.com",
            "unifi.localhost",
            "192.168.1.1:443",
            "192.168.1.256",
            "",
            "unifi.local.",
        ] {
            assert!(!is_local_host(bad), "{bad:?} must be refused");
        }
    }

    #[test]
    fn secret_handles_must_be_vault_shaped() {
        assert!(is_valid_secret_handle("secret://unifi-api-key"));
        assert!(is_valid_secret_handle("secret://adapters/unifi/api-key"));
        assert!(!is_valid_secret_handle("unifi-api-key"));
        assert!(!is_valid_secret_handle("secret://"));
        assert!(!is_valid_secret_handle("secret://adapters/../root"));
        assert!(!is_valid_secret_handle("secret://adapters//key"));
        assert!(!is_valid_secret_handle("secret://bad key"));
    }

    #[test]
    fn request_paths_never_contain_a_site_the_policy_did_not_validate() {
        assert_eq!(
            network_clients_path("default", false).expect("path"),
            "/proxy/network/api/s/default/stat/sta"
        );
        assert_eq!(
            network_clients_path("default", true).expect("path"),
            "/api/s/default/stat/sta"
        );
        assert_eq!(
            network_clients_path("../etc", false),
            Err(PolicyError::InvalidSite)
        );
    }

    #[test]
    fn replaying_the_same_inputs_is_deterministic() {
        let inputs = vec![
            UnifiInput::PollTick { at_ms: 1_000 },
            UnifiInput::NetworkBody {
                body: client_body("aa:bb:cc:dd:ee:ff"),
                at_ms: 2_000,
            },
            UnifiInput::ProtectBootstrapBody {
                body: json!({
                    "lastUpdateId": "cursor",
                    "cameras": [{ "id": "camera-1", "name": "Front Door", "state": 1 }]
                })
                .to_string()
                .into_bytes(),
                at_ms: 3_000,
            },
            UnifiInput::ProtectStreamState {
                at_ms: 3_100,
                open: true,
            },
            UnifiInput::ProtectPacket {
                bytes: encode_update_packet(
                    &ActionFrame::new("update", "camera-1", "camera"),
                    &PayloadFrame::Json(json!({ "isMotionDetected": true })),
                )
                .expect("encodes"),
                at_ms: 4_000,
            },
            UnifiInput::PollTick { at_ms: 5_000 },
        ];

        let mut first = UnifiReducer::new(policy());
        let mut second = UnifiReducer::new(policy());
        for input in inputs {
            let left = first.reduce(input.clone());
            let right = second.reduce(input);
            assert_eq!(left, right);
        }
        assert_eq!(first.state(), second.state());
    }

    #[test]
    fn a_deterministic_ring_id_is_stable_and_distinct() {
        let one = deterministic_uuid("camera-1", 1_700_000_000_000);
        let same = deterministic_uuid("camera-1", 1_700_000_000_000);
        let other = deterministic_uuid("camera-1", 1_700_000_000_001);
        assert_eq!(one, same);
        assert_ne!(one, other);
        assert_ne!(one, deterministic_uuid("camera-2", 1_700_000_000_000));
    }
}
