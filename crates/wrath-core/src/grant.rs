//! Fail-closed Grant primitive, sandbox capabilities, Exfiltration Triangle
//! validation, monotonic child delegation, Grant epochs, and Stream Capability Tokens.
//!
//! # Monotone Deny-Wins Semantics
//!
//! [`GrantTable`] evaluates grants with strict **monotone `Deny`-wins** semantics:
//!
//! 1. **Hard invariants first:** an `ephemeral` schema delivered to a `Storage` or
//!    `Agent` subscriber is ALWAYS `Deny`, regardless of any grant.
//! 2. **Monotone `Deny` wins:** if ANY active matching grant has [`GrantEffect::Deny`],
//!    the result is ALWAYS `Deny`. A narrower `Allow` (even one pinned to an exact
//!    [`ThingId`]) can NEVER carve out an exception under a broader `Deny`.
//!    To express "everything under `/zone/**` except `/zone/restricted`", write
//!    narrower `Allow` grants for the permitted subtrees instead of a carve-out.
//! 3. **Most-specific `Allow` / `Ask` wins:** `GrantTarget::Thing` outranks
//!    `GrantTarget::ExactPath`, which outranks `GrantTarget::PathGlob` (longest literal
//!    prefix), tie-breaking by schema specificity (`Exact` > `Family` > `Any`), then `Ask` over `Allow`.
//! 4. **Combined restrictive constraints (M1):** `max_rate`, `deny_tainted_llm`, and
//!    `max_hops` are combined across ALL matching grants (most restrictive wins).
//! 5. **Newly mounted Thing protection:** when a non-`ThingId`-pinned `Allow` matches
//!    a newly mounted Thing (`mounted_at > grant.created_at`, or unknown mount time)
//!    on a [`SafetyClass::Critical`] schema (or whenever `!grant.follow_new`), the grant
//!    downgrades to `Ask` (or `Deny` if the policy adapter is inactive). The one exception is
//!    a read by a principal the host named with [`GrantTable::allow_reading_new_critical`]
//!    (see [`crate::kernel::critical_protects`]); the owner reporting on its own Thing is never
//!    "newly mounted" to itself (see [`crate::kernel::decide_emit`]).
//! 6. **Default `Deny`:** if no grant matches, access is denied.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{CoreError, ManifestError};
use crate::event::{Origin, Provenance};
use crate::kernel::{GrantEvaluator, IdGen, KernelGrantState, PathLookup};
use crate::path::{monotonic_utc_now, Path, PathGlob, ThingId};
use crate::route::RouteFilter;
use crate::schema::{SafetyClass, SchemaName, SchemaPattern, SubscriberClass};

type HmacSha256 = Hmac<Sha256>;

/// A principal in Wrath, identified by a `Path` (e.g. `/principals/root`, `/adapters/http`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(transparent)]
pub struct PrincipalId(pub Path);

impl PrincipalId {
    /// Parses and validates a principal path.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        Ok(Self(Path::new(raw)?))
    }

    /// The built-in root human principal (`/principals/root`).
    pub fn root() -> Self {
        Self(Path::new("/principals/root").expect("static root path is valid"))
    }

    /// Returns `true` if this principal is the root principal.
    pub fn is_root(&self) -> bool {
        self.0.as_str() == "/principals/root"
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Authoritative classification of a registered principal (C3, C4).
///
/// The bus derives event [`Origin`] strictly from the principal's registered
/// `PrincipalKind` rather than trusting caller-supplied provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// Verified human principal; eligible to approve `Ask` grants when holding `BusAction::Approve`.
    Human,
    /// Deterministic local adapter or flow.
    #[default]
    Adapter,
    /// Adapter ingesting external untrusted inputs (webhooks, public feeds).
    ExternalUntrusted,
    /// Autonomous LLM / agent principal (always stamped `Origin::LlmDerived` and `SubscriberClass::Agent`).
    LlmAgent,
}

impl PrincipalKind {
    /// Maps this principal kind to its authoritative bus-stamped [`Origin`].
    pub fn origin(self) -> Origin {
        match self {
            Self::Human => Origin::Human,
            Self::Adapter => Origin::Adapter,
            Self::ExternalUntrusted => Origin::ExternalUntrusted,
            Self::LlmAgent => Origin::LlmDerived,
        }
    }
}

/// Bus-level actions governed by `Grant`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BusAction {
    /// Emit fact/response events.
    Emit,
    /// Receive events via a route, stream, or correlated response.
    Receive,
    /// Submit correlated request events.
    Request,
    /// Spawn child adapters with a monotonic subset of parent grants.
    Spawn,
    /// Alias or move a ThingId onto a destination Path (checked on both source and destination).
    Mount,
    /// Approve or deny suspended `Ask` requests (human principals only, C3).
    Approve,
    /// Register new versioned schemas in `SchemaRegistry` (C5).
    RegisterSchema,
}

/// Validates that `cidr` is strictly contained within a private / local IP range:
/// - IPv4 RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
/// - IPv4 loopback (`127.0.0.0/8`)
/// - IPv4 link-local (`169.254.0.0/16`)
/// - IPv6 loopback (`::1/128`)
/// - IPv6 ULA (`fc00::/7`)
/// - IPv6 link-local (`fe80::/10`)
///
/// Rejects `0.0.0.0/0`, `::/0`, public CIDRs, overly broad prefixes like `10.0.0.0/7`,
/// and malformed strings (M6).
pub fn is_strictly_local_cidr(cidr: &str) -> bool {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u8>() else {
        return false;
    };

    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return false;
            }
            let addr = u32::from(v4);
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            let net = addr & mask;
            let bcast = net | !mask;

            // Both network address and broadcast address must fall in the SAME local block.
            let in_range = |start: u32, end: u32| net >= start && bcast <= end;
            in_range(0x0A00_0000, 0x0AFF_FFFF) // 10.0.0.0/8
                || in_range(0xAC10_0000, 0xAC1F_FFFF) // 172.16.0.0/12
                || in_range(0xC0A8_0000, 0xC0A8_FFFF) // 192.168.0.0/16
                || in_range(0x7F00_0000, 0x7FFF_FFFF) // 127.0.0.0/8
                || in_range(0xA9FE_0000, 0xA9FE_FFFF) // 169.254.0.0/16
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return false;
            }
            let addr = u128::from(v6);
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            let net = addr & mask;
            let end = net | !mask;

            let in_range = |start: u128, finish: u128| net >= start && end <= finish;
            // ::1/128
            in_range(1, 1)
                // fc00::/7 (fc00:: ..= fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)
                || in_range(
                    0xfc00_0000_0000_0000_0000_0000_0000_0000,
                    0xfdff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
                )
                // fe80::/10 (fe80:: ..= febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff)
                || in_range(
                    0xfe80_0000_0000_0000_0000_0000_0000_0000,
                    0xfebf_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
                )
        }
    }
}

/// The shortest interval, in milliseconds, at which the host may wake an adapter on a
/// [`SandboxCapability::Timer`].
pub const MIN_TIMER_INTERVAL_MS: u32 = 1_000;

/// The most a [`SandboxCapability::Kv`] store may hold, keys and values counted: 16 MiB.
pub const MAX_KV_BYTES: u32 = 16 * 1024 * 1024;

/// The lowest port a [`SandboxCapability::UdpLan`] may name: below it are the computer's own
/// services (DNS, DHCP, NTP), never one an adapter talks to.
pub const MIN_UDP_LAN_PORT: u16 = 1024;

/// The most ranges or ports one [`SandboxCapability::UdpLan`] may name.
pub const MAX_UDP_LAN_ENTRIES: usize = 32;

/// The private IPv4 blocks a [`SandboxCapability::UdpLan`] range must sit inside: RFC 1918 and
/// loopback. Link-local (`169.254.0.0/16`) is left out: it holds the cloud metadata address.
const PRIVATE_IPV4_BLOCKS: &[(u32, u8)] = &[
    (0x0A00_0000, 8),  // 10.0.0.0/8
    (0xAC10_0000, 12), // 172.16.0.0/12
    (0xC0A8_0000, 16), // 192.168.0.0/16
    (0x7F00_0000, 8),  // 127.0.0.0/8
];

/// Parses `a.b.c.d/prefix` as an IPv4 network: the address must be the network's own (no host
/// bits set), so a range reads exactly as wide as it is.
pub fn parse_ipv4_cidr(cidr: &str) -> Option<(u32, u8)> {
    let (ip_str, prefix_str) = cidr.trim().split_once('/')?;
    let ip: std::net::Ipv4Addr = ip_str.parse().ok()?;
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let addr = u32::from(ip);
    if addr & ipv4_mask(prefix) != addr {
        return None;
    }
    Some((addr, prefix))
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        !0u32 << (32 - u32::from(prefix))
    }
}

/// Whether the network `inner` lies wholly inside the network `outer`.
fn ipv4_within(inner: (u32, u8), outer: (u32, u8)) -> bool {
    inner.1 >= outer.1 && inner.0 & ipv4_mask(outer.1) == outer.0
}

/// Whether `cidr` is an IPv4 network wholly inside RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`,
/// `192.168.0.0/16`) or loopback (`127.0.0.0/8`), written with its network address.
///
/// Stricter than [`is_strictly_local_cidr`]: no IPv6, no link-local (it holds the cloud metadata
/// address `169.254.169.254`), and `192.168.1.1/24` is refused for `192.168.1.0/24`.
pub fn is_private_ipv4_cidr(cidr: &str) -> bool {
    parse_ipv4_cidr(cidr).is_some_and(|net| {
        PRIVATE_IPV4_BLOCKS
            .iter()
            .any(|block| ipv4_within(net, *block))
    })
}

/// Whether `ip` falls inside one of `cidrs` (each read by [`parse_ipv4_cidr`]).
pub fn ipv4_in_cidrs(ip: std::net::Ipv4Addr, cidrs: &[String]) -> bool {
    let addr = u32::from(ip);
    cidrs
        .iter()
        .filter_map(|c| parse_ipv4_cidr(c))
        .any(|(net, prefix)| addr & ipv4_mask(prefix) == net)
}

/// Whether the IPv4 network `child` lies wholly inside one of `parents`.
fn ipv4_cidr_covered(child: &str, parents: &[String]) -> bool {
    let Some(child) = parse_ipv4_cidr(child) else {
        return false;
    };
    parents
        .iter()
        .filter_map(|p| parse_ipv4_cidr(p))
        .any(|parent| ipv4_within(child, parent))
}

/// Network egress capability declared in an adapter manifest (Invariant 7).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum EgressRule {
    /// No network access permitted.
    None,
    /// Local network / loopback / RFC1918 / link-local / ULA CIDRs only (no public internet egress).
    LocalOnly { cidrs: Vec<String> },
    /// Internet egress restricted to explicit host/domain patterns.
    HostPattern { hosts: Vec<String> },
}

impl EgressRule {
    /// Returns `true` if this egress rule permits internet egress outside strictly private/local CIDRs.
    pub fn allows_internet(&self) -> bool {
        match self {
            Self::None => false,
            Self::HostPattern { hosts } => !hosts.is_empty(),
            Self::LocalOnly { cidrs } => cidrs.iter().any(|c| !is_strictly_local_cidr(c)),
        }
    }

    /// Conservative intersection of a child egress request against a parent egress rule (H1).
    ///
    /// `LocalOnly ∩ HostPattern` is strictly `None` (a parent with internet host patterns
    /// does NOT hold arbitrary LAN CIDR egress).
    pub fn intersect(&self, parent: &EgressRule) -> Option<EgressRule> {
        match (self, parent) {
            (Self::None, _) | (_, Self::None) => Some(Self::None),
            (Self::LocalOnly { cidrs: c }, Self::LocalOnly { cidrs: p }) => {
                let allowed: Vec<String> = c
                    .iter()
                    .filter(|x| is_strictly_local_cidr(x) && p.contains(x))
                    .cloned()
                    .collect();
                if allowed.is_empty() {
                    Some(Self::None)
                } else {
                    Some(Self::LocalOnly { cidrs: allowed })
                }
            }
            // H1: LocalOnly ∩ HostPattern = None (and vice versa).
            (Self::LocalOnly { .. }, Self::HostPattern { .. }) => None,
            (Self::HostPattern { .. }, Self::LocalOnly { .. }) => None,
            (Self::HostPattern { hosts: c }, Self::HostPattern { hosts: p }) => {
                let allowed: Vec<String> = c
                    .iter()
                    .filter(|ch| {
                        HostPattern::parse(ch).is_some_and(|child| {
                            p.iter()
                                .filter_map(|ph| HostPattern::parse(ph))
                                .any(|parent| parent.covers(child))
                        })
                    })
                    .cloned()
                    .collect();
                if allowed.is_empty() {
                    None
                } else {
                    Some(Self::HostPattern { hosts: allowed })
                }
            }
        }
    }
}

/// A host or a set of strict subdomains. Parse both sides before comparing:
/// even two identical malformed patterns must confer no authority.
#[derive(Clone, Copy)]
struct HostPattern<'a> {
    name: &'a str,
    subdomains: bool,
}

impl<'a> HostPattern<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        let raw = raw.trim().trim_end_matches('.');
        let suffix = raw.strip_prefix("*.");
        let name = suffix.unwrap_or(raw);
        if name.contains(':') {
            let address = name
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(name);
            if suffix.is_some() || address.parse::<std::net::Ipv6Addr>().is_err() {
                return None;
            }
        } else if !name.split('.').all(|label| {
            !label.is_empty()
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) {
            return None;
        }
        Some(Self { name, subdomains: suffix.is_some() })
    }

    fn covers(self, child: Self) -> bool {
        if self.name.eq_ignore_ascii_case(child.name) {
            // Equal wildcards cover one another, but never the apex.
            return self.subdomains == child.subdomains;
        }
        let prefix = child.name.len().saturating_sub(self.name.len());
        self.subdomains
            && prefix > 1
            && child.name.as_bytes()[prefix - 1] == b'.'
            && child.name[prefix..].eq_ignore_ascii_case(self.name)
    }
}

/// Match a concrete destination against an exact host or a `*.domain` pattern.
/// A bare `*` grants nothing. Wildcards cover one or more whole labels.
pub fn host_matches_pattern(pattern: &str, host: &str) -> bool {
    let (Some(parent), Some(target)) = (HostPattern::parse(pattern), HostPattern::parse(host)) else {
        return false;
    };
    !target.subdomains && parent.covers(target)
}

/// Secret access mode declared in an adapter manifest.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SecretMode {
    /// Default: adapter sees only an opaque handle (e.g. `secret://provider_oauth`);
    /// the egress broker injects tokens out-of-band.
    OpaqueHandle { handle: String },
    /// Escape hatch for local binary protocols: raw secret material available locally.
    /// MUST NOT be combined with internet egress (Exfiltration Triangle invariant).
    DirectLocalOnly { handle: String },
}

/// Off-bus sandbox capability declared in an adapter manifest (Invariant 7).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", content = "spec", rename_all = "snake_case")]
pub enum SandboxCapability {
    Egress(EgressRule),
    Hardware(String),
    Secret(SecretMode),
    /// Datagrams to devices on the local network, sent by the host on the adapter's behalf:
    /// only to addresses inside `cidrs` (private IPv4: RFC 1918 or loopback), only to `ports`
    /// (each 1024 or above), and to the broadcast address only when `broadcast` is set. It
    /// never stacks with internet egress (decision 0015).
    UdpLan {
        cidrs: Vec<String>,
        ports: Vec<u16>,
        broadcast: bool,
    },
    /// The host wakes the adapter no more often than every `min_interval_ms` (1000 at least).
    Timer {
        min_interval_ms: u32,
    },
    /// A private key-value store the host keeps for the adapter, holding at most `max_bytes`
    /// of keys and values together (1 byte to 16 MiB).
    Kv {
        max_bytes: u32,
    },
}

/// Enforces the **Exfiltration Triangle invariant** and validates all `LocalOnly` CIDRs (M6).
///
/// - An adapter declaring [`SecretMode::DirectLocalOnly`] CANNOT combine with internet egress
///   (including `HostPattern` or any `LocalOnly` rule containing non-private/public CIDRs like `0.0.0.0/0`).
/// - Every `LocalOnly` CIDR MUST be strictly private/RFC1918/loopback/link-local/ULA.
pub fn validate_sandbox_capabilities(caps: &[SandboxCapability]) -> Result<(), ManifestError> {
    let direct_secrets: Vec<&str> = caps
        .iter()
        .filter_map(|cap| match cap {
            SandboxCapability::Secret(SecretMode::DirectLocalOnly { handle }) => {
                Some(handle.as_str())
            }
            _ => None,
        })
        .collect();

    if !direct_secrets.is_empty() {
        for cap in caps {
            if let SandboxCapability::Egress(rule) = cap {
                if rule.allows_internet() {
                    return Err(ManifestError::ExfiltrationTriangleViolation {
                        secret_handle: direct_secrets[0].to_string(),
                        egress: format!("{rule:?}"),
                    });
                }
            }
        }
    }

    // 0015: datagrams to the local network never stack with internet egress, whatever the
    // secrets: an adapter that hears the home's network must not be able to tell the internet.
    if caps
        .iter()
        .any(|cap| matches!(cap, SandboxCapability::UdpLan { .. }))
    {
        for cap in caps {
            if let SandboxCapability::Egress(rule) = cap {
                if rule.allows_internet() {
                    return Err(ManifestError::LocalNetworkAndInternetEgress {
                        egress: format!("{rule:?}"),
                    });
                }
            }
        }
    }

    let mut timers = 0usize;
    let mut stores = 0usize;
    for cap in caps {
        match cap {
            SandboxCapability::UdpLan { cidrs, ports, .. } => validate_udp_lan(cidrs, ports)?,
            SandboxCapability::Timer { min_interval_ms } => {
                timers += 1;
                if *min_interval_ms < MIN_TIMER_INTERVAL_MS {
                    return Err(ManifestError::Invalid(format!(
                        "a timer may wake an adapter every {MIN_TIMER_INTERVAL_MS} ms at most, not every {min_interval_ms} ms"
                    )));
                }
            }
            SandboxCapability::Kv { max_bytes } => {
                stores += 1;
                if *max_bytes == 0 || *max_bytes > MAX_KV_BYTES {
                    return Err(ManifestError::Invalid(format!(
                        "a private store holds from 1 byte to {MAX_KV_BYTES} bytes, not {max_bytes}"
                    )));
                }
            }
            _ => {}
        }
    }
    if timers > 1 {
        return Err(ManifestError::Invalid(
            "an adapter declares one timer at most".to_string(),
        ));
    }
    if stores > 1 {
        return Err(ManifestError::Invalid(
            "an adapter declares one store at most".to_string(),
        ));
    }

    // M6: Validate every LocalOnly CIDR is strictly private/local even without DirectLocalOnly.
    for cap in caps {
        if let SandboxCapability::Egress(EgressRule::LocalOnly { cidrs }) = cap {
            for cidr in cidrs {
                if !is_strictly_local_cidr(cidr) {
                    return Err(ManifestError::Invalid(format!(
                        "LocalOnly egress CIDR '{cidr}' is not a strictly private/local range"
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Checks one [`SandboxCapability::UdpLan`]'s ranges and ports.
fn validate_udp_lan(cidrs: &[String], ports: &[u16]) -> Result<(), ManifestError> {
    if cidrs.is_empty() {
        return Err(ManifestError::Invalid(
            "local datagrams need at least one private range to reach".to_string(),
        ));
    }
    if cidrs.len() > MAX_UDP_LAN_ENTRIES || ports.len() > MAX_UDP_LAN_ENTRIES {
        return Err(ManifestError::Invalid(format!(
            "local datagrams name at most {MAX_UDP_LAN_ENTRIES} ranges and {MAX_UDP_LAN_ENTRIES} ports"
        )));
    }
    for cidr in cidrs {
        if !is_private_ipv4_cidr(cidr) {
            return Err(ManifestError::Invalid(format!(
                "'{cidr}' is not a private IPv4 range inside 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 127.0.0.0/8"
            )));
        }
    }
    if ports.is_empty() {
        return Err(ManifestError::Invalid(
            "local datagrams need at least one port to reach".to_string(),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for port in ports {
        if *port < MIN_UDP_LAN_PORT {
            return Err(ManifestError::Invalid(format!(
                "port {port} belongs to the computer's own services; a port to reach is {MIN_UDP_LAN_PORT} or above"
            )));
        }
        if !seen.insert(*port) {
            return Err(ManifestError::Invalid(format!(
                "port {port} is named twice"
            )));
        }
    }
    Ok(())
}

/// Computes the monotonic intersection of child sandbox capabilities against parent capabilities.
pub fn intersect_sandbox_capabilities(
    parent: &[SandboxCapability],
    child: &[SandboxCapability],
) -> Result<Vec<SandboxCapability>, ManifestError> {
    let mut effective = Vec::new();

    for c in child {
        match c {
            SandboxCapability::Egress(c_rule) => {
                for p in parent {
                    if let SandboxCapability::Egress(p_rule) = p {
                        if let Some(inter) = c_rule.intersect(p_rule) {
                            if !matches!(inter, EgressRule::None) {
                                effective.push(SandboxCapability::Egress(inter));
                            }
                        }
                    }
                }
            }
            SandboxCapability::Hardware(c_hw) => {
                let allowed = parent
                    .iter()
                    .any(|p| matches!(p, SandboxCapability::Hardware(p_hw) if p_hw == c_hw));
                if allowed {
                    effective.push(SandboxCapability::Hardware(c_hw.clone()));
                }
            }
            SandboxCapability::Secret(c_sec) => {
                let allowed = parent.iter().any(|p| match (c_sec, p) {
                    (
                        SecretMode::OpaqueHandle { handle: ch },
                        SandboxCapability::Secret(SecretMode::OpaqueHandle { handle: ph }),
                    ) => ch == ph,
                    (
                        SecretMode::OpaqueHandle { handle: ch },
                        SandboxCapability::Secret(SecretMode::DirectLocalOnly { handle: ph }),
                    ) => ch == ph,
                    (
                        SecretMode::DirectLocalOnly { handle: ch },
                        SandboxCapability::Secret(SecretMode::DirectLocalOnly { handle: ph }),
                    ) => ch == ph,
                    // Never allow child to escalate OpaqueHandle -> DirectLocalOnly
                    (
                        SecretMode::DirectLocalOnly { .. },
                        SandboxCapability::Secret(SecretMode::OpaqueHandle { .. }),
                    ) => false,
                    _ => false,
                });
                if allowed {
                    effective.push(SandboxCapability::Secret(c_sec.clone()));
                }
            }
            SandboxCapability::UdpLan {
                cidrs: c_cidrs,
                ports: c_ports,
                broadcast: c_broadcast,
            } => {
                for p in parent {
                    if let SandboxCapability::UdpLan {
                        cidrs: p_cidrs,
                        ports: p_ports,
                        broadcast: p_broadcast,
                    } = p
                    {
                        let cidrs: Vec<String> = c_cidrs
                            .iter()
                            .filter(|c| ipv4_cidr_covered(c, p_cidrs))
                            .cloned()
                            .collect();
                        let ports: Vec<u16> = c_ports
                            .iter()
                            .filter(|port| p_ports.contains(port))
                            .copied()
                            .collect();
                        if !cidrs.is_empty() && !ports.is_empty() {
                            effective.push(SandboxCapability::UdpLan {
                                cidrs,
                                ports,
                                broadcast: *c_broadcast && *p_broadcast,
                            });
                        }
                    }
                }
            }
            SandboxCapability::Timer {
                min_interval_ms: c_ms,
            } => {
                // A child never ticks faster than its parent.
                let parent_ms = parent.iter().find_map(|p| match p {
                    SandboxCapability::Timer { min_interval_ms } => Some(*min_interval_ms),
                    _ => None,
                });
                if let Some(p_ms) = parent_ms {
                    effective.push(SandboxCapability::Timer {
                        min_interval_ms: (*c_ms).max(p_ms),
                    });
                }
            }
            SandboxCapability::Kv { max_bytes: c_bytes } => {
                // A child never stores more than its parent.
                let parent_bytes = parent.iter().find_map(|p| match p {
                    SandboxCapability::Kv { max_bytes } => Some(*max_bytes),
                    _ => None,
                });
                if let Some(p_bytes) = parent_bytes {
                    effective.push(SandboxCapability::Kv {
                        max_bytes: (*c_bytes).min(p_bytes),
                    });
                }
            }
        }
    }

    validate_sandbox_capabilities(&effective)?;
    Ok(effective)
}

/// Decision effect of a Grant (Invariant 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrantEffect {
    Allow,
    Ask,
    Deny,
}

/// Target selector on a Grant or Route.
///
/// Specificity order: `Thing` > `ExactPath` > `PathGlob`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum GrantTarget {
    /// Pinned directly to an immutable `ThingId` (survives path renames; never transfers on replacement).
    Thing(ThingId),
    /// Matches one exact path.
    ExactPath(Path),
    /// Matches a path glob pattern.
    PathGlob(PathGlob),
}

impl GrantTarget {
    /// Returns `true` if this target matches `(thing_id, path)`.
    pub fn matches(&self, thing_id: ThingId, path: &Path) -> bool {
        match self {
            Self::Thing(id) => *id == thing_id,
            Self::ExactPath(p) => p == path,
            Self::PathGlob(glob) => glob.matches(path),
        }
    }

    /// Specificity ranking tuple; higher values win among non-Deny grants.
    pub fn specificity(&self) -> (u8, u8, usize, usize, usize) {
        match self {
            Self::Thing(_) => (3, 1, usize::MAX, usize::MAX, usize::MAX),
            Self::ExactPath(p) => {
                let segs = p.segments().len();
                (2, 1, segs, segs, p.as_str().len())
            }
            Self::PathGlob(g) => {
                let (a, b, c, d) = g.specificity();
                (1, a, b, c, d)
            }
        }
    }

    /// Returns `true` if `self` is pinned directly to an immutable `ThingId`.
    pub fn is_thing_pinned(&self) -> bool {
        matches!(self, Self::Thing(_))
    }

    /// Conservative subset check used in monotonic child delegation and token scoping.
    ///
    /// Takes any pure mount lookup ([`PathLookup`]): the shared `PathTree` shell or the pure
    /// [`crate::kernel::KernelPathState`].
    pub fn is_subset_of<P: PathLookup + ?Sized>(&self, parent: &GrantTarget, tree: &P) -> bool {
        match (self, parent) {
            (Self::Thing(c), Self::Thing(p)) => c == p,
            (Self::Thing(c), Self::ExactPath(p)) => tree.paths_for(*c).iter().any(|cp| cp == p),
            (Self::Thing(c), Self::PathGlob(g)) => {
                tree.paths_for(*c).iter().any(|cp| g.matches(cp))
            }
            (Self::ExactPath(c), Self::Thing(p)) => tree.resolve(c) == Some(*p),
            (Self::ExactPath(c), Self::ExactPath(p)) => c == p,
            (Self::ExactPath(c), Self::PathGlob(g)) => g.matches(c),
            (Self::PathGlob(_), Self::Thing(_)) => false,
            (Self::PathGlob(c), Self::ExactPath(p)) => c.as_str() == p.as_str(),
            (Self::PathGlob(c), Self::PathGlob(p)) => c.is_subset_of(p),
        }
    }

    /// Conservative overlap check: returns `true` if there could exist a `(ThingId, Path)`
    /// matched by both `self` and `other`.
    pub fn may_overlap<P: PathLookup + ?Sized>(&self, other: &GrantTarget, tree: &P) -> bool {
        match (self, other) {
            (Self::Thing(a), Self::Thing(b)) => a == b,
            (Self::Thing(t), Self::ExactPath(p)) | (Self::ExactPath(p), Self::Thing(t)) => {
                tree.resolve(p) == Some(*t) || tree.paths_for(*t).iter().any(|tp| tp == p)
            }
            (Self::Thing(t), Self::PathGlob(g)) | (Self::PathGlob(g), Self::Thing(t)) => {
                tree.paths_for(*t).iter().any(|tp| g.matches(tp))
            }
            (Self::ExactPath(a), Self::ExactPath(b)) => a == b,
            (Self::ExactPath(p), Self::PathGlob(g)) | (Self::PathGlob(g), Self::ExactPath(p)) => {
                g.matches(p)
            }
            (Self::PathGlob(a), Self::PathGlob(b)) => path_globs_may_overlap(a, b),
        }
    }
}

fn path_globs_may_overlap(a: &PathGlob, b: &PathGlob) -> bool {
    let a_segs = a.segments();
    let b_segs = b.segments();
    let a_rec = a_segs.last() == Some(&"**");
    let b_rec = b_segs.last() == Some(&"**");
    let a_core = if a_rec {
        &a_segs[..a_segs.len() - 1]
    } else {
        &a_segs[..]
    };
    let b_core = if b_rec {
        &b_segs[..b_segs.len() - 1]
    } else {
        &b_segs[..]
    };

    if !a_rec && !b_rec && a_core.len() != b_core.len() {
        return false;
    }
    if !a_rec && a_core.len() < b_core.len() {
        return false;
    }
    if !b_rec && b_core.len() < a_core.len() {
        return false;
    }

    a_core
        .iter()
        .zip(b_core.iter())
        .all(|(x, y)| *x == "*" || *y == "*" || x == y)
}

/// Rate limit and cooldown policy attached to a Grant (Invariant 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
pub struct RateLimit {
    /// Maximum number of events/requests allowed within `window_ms`.
    pub max_events: u32,
    /// Sliding window duration in milliseconds.
    pub window_ms: u64,
    /// Optional minimum cooldown between consecutive invocations in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_ms: Option<u64>,
}

impl RateLimit {
    /// Returns the stricter of two rate limits for monotonic delegation and constraint combination.
    ///
    /// Guarantees BOTH:
    /// - burst size `max_events <= min(x.max_events, y.max_events)` (never allows a larger burst), AND
    /// - sustained rate `max_events / window_ms <= min(x_rate, y_rate)`.
    pub fn tighten(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (None, x) | (x, None) => x,
            (Some(x), Some(y)) => {
                let burst = x.max_events.min(y.max_events);
                let cooldown_ms = match (x.cooldown_ms, y.cooldown_ms) {
                    (Some(cx), Some(cy)) => Some(cx.max(cy)),
                    (Some(c), None) | (None, Some(c)) => Some(c),
                    (None, None) => None,
                };
                if burst == 0 {
                    return Some(Self {
                        max_events: 0,
                        window_ms: x.window_ms.max(y.window_ms).max(1),
                        cooldown_ms,
                    });
                }

                let required_window = |limit: RateLimit| -> u64 {
                    let w = limit.window_ms.max(1) as u128;
                    let m = limit.max_events.max(1) as u128;
                    let b = burst as u128;
                    let ceil_w = (b * w).div_ceil(m);
                    u64::try_from(ceil_w).unwrap_or(u64::MAX).max(1)
                };
                let window_ms = required_window(x).max(required_window(y));
                Some(Self {
                    max_events: burst,
                    window_ms,
                    cooldown_ms,
                })
            }
        }
    }
}

/// Additional guardrails attached to a Grant.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ToSchema)]
pub struct GrantConstraints {
    /// Token-bucket / sliding-window rate limit + optional cooldown (Invariant 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rate: Option<RateLimit>,
    /// Blocks requests/events where `llm_derived && tainted_by_external` (Invariant 9).
    #[serde(default)]
    pub deny_tainted_llm: bool,
    /// Optional absolute expiry timestamp (TTL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Maximum allowed `hop_count` on events governed by this grant (Invariant 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hops: Option<u8>,
}

impl GrantConstraints {
    /// Computes the stricter intersection of parent and child constraints.
    pub fn intersect(&self, other: &Self) -> Self {
        let expires_at = match (self.expires_at, other.expires_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let max_hops = match (self.max_hops, other.max_hops) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        Self {
            max_rate: RateLimit::tighten(self.max_rate, other.max_rate),
            deny_tainted_llm: self.deny_tainted_llm || other.deny_tainted_llm,
            expires_at,
            max_hops,
        }
    }
}

/// Core Grant primitive authorizing or restricting a principal's bus actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Grant {
    pub id: Uuid,
    pub principal: PrincipalId,
    pub action: BusAction,
    pub target: GrantTarget,
    pub schema: SchemaPattern,
    pub effect: GrantEffect,
    #[serde(default)]
    pub constraints: GrantConstraints,
    /// Creation timestamp used to detect newly mounted Things under non-pinned grants.
    pub created_at: DateTime<Utc>,
    /// If `false`, a non-`ThingId`-pinned grant does NOT auto-allow Things mounted
    /// after `created_at` (even for `SafetyClass::Standard` schemas), downgrading
    /// hardware replacements to `Ask` (H3).
    ///
    /// Defaults identically in [`Grant::new`] and JSON deserialization: `false` for
    /// [`GrantTarget::ExactPath`] and `true` for [`GrantTarget::PathGlob`] / [`GrantTarget::Thing`].
    /// For `SafetyClass::Critical` schemas, newly mounted Things ALWAYS downgrade
    /// to `Ask` under non-pinned grants regardless of `follow_new` (except a read by a
    /// principal the host let read new Critical Things, see
    /// [`GrantTable::allow_reading_new_critical`]).
    #[schema(required = false)]
    pub follow_new: bool,
    pub issued_by: PrincipalId,
    /// Optional parent grant ID for delegated child grants (enables cascading revocation, H1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_grant_id: Option<Uuid>,
}

impl<'de> Deserialize<'de> for Grant {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct GrantRaw {
            id: Uuid,
            principal: PrincipalId,
            action: BusAction,
            target: GrantTarget,
            schema: SchemaPattern,
            effect: GrantEffect,
            #[serde(default)]
            constraints: GrantConstraints,
            created_at: DateTime<Utc>,
            #[serde(default)]
            follow_new: Option<bool>,
            issued_by: PrincipalId,
            #[serde(default)]
            parent_grant_id: Option<Uuid>,
        }

        let raw = GrantRaw::deserialize(deserializer)?;
        let follow_new = raw
            .follow_new
            .unwrap_or_else(|| Grant::default_follow_new(&raw.target));
        Ok(Self {
            id: raw.id,
            principal: raw.principal,
            action: raw.action,
            target: raw.target,
            schema: raw.schema,
            effect: raw.effect,
            constraints: raw.constraints,
            created_at: raw.created_at,
            follow_new,
            issued_by: raw.issued_by,
            parent_grant_id: raw.parent_grant_id,
        })
    }
}

impl Grant {
    /// Canonical default value for `follow_new` shared by [`Grant::new`] and JSON serde:
    /// `false` for [`GrantTarget::ExactPath`] (H3) and `true` for `PathGlob` / `Thing`.
    pub fn default_follow_new(target: &GrantTarget) -> bool {
        !matches!(target, GrantTarget::ExactPath(_))
    }

    /// Creates a new Grant stamped with the current monotonic UTC timestamp.
    ///
    /// Defaults `follow_new = false` for [`GrantTarget::ExactPath`] (H3) so hardware
    /// replacement on a path downgrades to `Ask`, and `true` for `PathGlob` / `Thing`.
    pub fn new(
        principal: PrincipalId,
        action: BusAction,
        target: GrantTarget,
        schema: SchemaPattern,
        effect: GrantEffect,
        issued_by: PrincipalId,
    ) -> Self {
        let follow_new = Self::default_follow_new(&target);
        Self {
            id: Uuid::now_v7(),
            principal,
            action,
            target,
            schema,
            effect,
            constraints: GrantConstraints::default(),
            created_at: monotonic_utc_now(),
            follow_new,
            issued_by,
            parent_grant_id: None,
        }
    }

    pub fn with_constraints(mut self, constraints: GrantConstraints) -> Self {
        self.constraints = constraints;
        self
    }

    pub fn with_follow_new(mut self, follow_new: bool) -> Self {
        self.follow_new = follow_new;
        self
    }

    pub fn with_created_at(mut self, created_at: DateTime<Utc>) -> Self {
        self.created_at = created_at;
        self
    }

    /// Returns `true` if this grant has expired at `now`.
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.constraints
            .expires_at
            .is_some_and(|expiry| now >= expiry)
    }
}

/// Monotonic epoch incremented whenever a principal's grants are revoked or changed (Invariant 10).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize, ToSchema,
)]
#[serde(transparent)]
pub struct GrantEpoch(pub u64);

impl fmt::Display for GrantEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Short-lived capability token bound to `(principal, grant_epoch, target, schema, expires_at)` (Invariant 10).
///
/// Revoking any grant for `principal` increments their `GrantEpoch` and immediately
/// invalidates all previously minted tokens and active streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct StreamCapabilityToken {
    pub token_id: Uuid,
    pub principal: PrincipalId,
    pub grant_epoch: GrantEpoch,
    pub target: GrantTarget,
    pub schema: SchemaPattern,
    pub expires_at: DateTime<Utc>,
    /// Base64url-encoded HMAC-SHA256 tag verified in constant time against the bus's CSPRNG key.
    pub signature: String,
}

impl StreamCapabilityToken {
    /// Encodes the token as a compact opaque Bearer string (`wrath_cap_<base64url>`).
    pub fn encode_bearer(&self) -> Result<String, CoreError> {
        let json = serde_json::to_vec(self)
            .map_err(|e| CoreError::InvalidToken(format!("serialization failed: {e}")))?;
        Ok(format!("wrath_cap_{}", URL_SAFE_NO_PAD.encode(json)))
    }

    /// Decodes a Bearer token string produced by [`Self::encode_bearer`].
    pub fn decode_bearer(raw: &str) -> Result<Self, CoreError> {
        let encoded = raw
            .strip_prefix("wrath_cap_")
            .ok_or_else(|| CoreError::InvalidToken("missing 'wrath_cap_' prefix".to_string()))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| CoreError::InvalidToken(format!("invalid base64: {e}")))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| CoreError::InvalidToken(format!("invalid token payload: {e}")))
    }

    /// Returns `true` if this token's `(target, schema)` scope covers `(thing_id, path, schema)` (M8).
    pub fn allows_event(&self, thing_id: ThingId, path: &Path, schema: &SchemaName) -> bool {
        self.target.matches(thing_id, path) && self.schema.matches(schema)
    }

    /// Returns `true` if this token's `(target, schema)` scope covers the entire `RouteFilter` (M8).
    pub fn allows_filter<P: PathLookup + ?Sized>(&self, filter: &RouteFilter, paths: &P) -> bool {
        filter.target.is_subset_of(&self.target, paths) && filter.schema.is_subset_of(&self.schema)
    }

    fn signing_payload(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            &self.token_id,
            &self.principal,
            &self.grant_epoch,
            &self.target,
            &self.schema,
            &self.expires_at,
        ))
        .unwrap_or_default()
    }
}

/// Input parameters for a single deterministic `GrantTable::evaluate` call.
#[derive(Debug, Clone)]
pub struct GrantCheck<'a> {
    pub principal: &'a PrincipalId,
    pub subscriber_class: SubscriberClass,
    pub action: BusAction,
    pub thing_id: ThingId,
    pub path: &'a Path,
    pub schema: &'a SchemaName,
    pub schema_ephemeral: bool,
    pub schema_safety: SafetyClass,
    pub thing_mounted_at: Option<DateTime<Utc>>,
    pub provenance: Provenance,
    pub hop_count: u8,
    pub now: DateTime<Utc>,
}

/// Reason a grant check was denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    AgentCeiling,
    EphemeralRestricted,
    ExplicitDeny { grant_id: Uuid },
    TaintedLlmBlocked { grant_id: Uuid },
    MaxHopsExceeded { grant_id: Uuid, max_hops: u8 },
    PolicyUnavailable,
    NoMatchingGrant,
    /// The principal's [`CriticalRule::Never`] refuses every request on a
    /// `SafetyClass::Critical` schema, whatever its grants say.
    CriticalRefused,
    /// The principal's [`CriticalRule`] says it must ask, or may never act, so it may
    /// never answer an approval either.
    NotAnApprover,
    /// A request on a `SafetyClass::Critical` schema follows from something an assistant did
    /// (its provenance is LLM-derived) but is sent by someone else, such as a routine the
    /// assistant's change set off: it is refused, and never waits for an approval.
    FollowsFromAssistant,
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AgentCeiling => write!(f, "an agent cannot administer the hub"),
            Self::EphemeralRestricted => {
                write!(f, "ephemeral schema cannot be delivered to storage or agent subscribers")
            }
            Self::ExplicitDeny { grant_id } => write!(f, "denied by explicit grant {grant_id}"),
            Self::TaintedLlmBlocked { grant_id } => {
                write!(f, "tainted LLM provenance blocked by grant {grant_id}")
            }
            Self::MaxHopsExceeded { grant_id, max_hops } => {
                write!(f, "hop_count exceeds max_hops ({max_hops}) on grant {grant_id}")
            }
            Self::PolicyUnavailable => {
                write!(f, "policy adapter unavailable; failing closed on Ask")
            }
            Self::NoMatchingGrant => write!(f, "no matching grant (default deny)"),
            Self::CriticalRefused => {
                write!(f, "this principal may never act on a Critical Thing")
            }
            Self::NotAnApprover => write!(f, "this principal may not answer approvals"),
            Self::FollowsFromAssistant => write!(
                f,
                "this change follows from something an assistant did, and nothing an assistant \
                 sets off may make a change that only a person may allow"
            ),
        }
    }
}

/// What a principal may do with Critical Things: every `SafetyClass::Critical` schema, the
/// ones whose actions reach the physical world in ways a household protects.
///
/// Set only by the host, from the household role it gave a person or from what one of its own
/// parts is for ([`GrantTable::set_critical_rule`]); no grant, manifest or API call can
/// set it. It is applied after the principal's grants have chosen a winner, so it holds whatever
/// those grants say and however specific they are (a grant pinned to one Thing included). A
/// principal without a rule keeps the plain grant decision and the newly-mounted protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CriticalRule {
    /// The hub's owner, or someone the owner trusts like themselves: reads, acts on and approves
    /// Critical Things under its grants, including Things mounted after those grants were
    /// written. The person deciding is the one acting, so nobody else is asked.
    Owner,
    /// Every request on a Critical Thing waits for a person's approval, and the principal may
    /// never answer an approval itself.
    AskFirst,
    /// Every request on a Critical Thing is refused, and the principal may never answer an
    /// approval.
    Never,
}

impl CriticalRule {
    /// Whether this rule lets the principal answer approvals at all.
    pub fn may_approve(self) -> bool {
        matches!(self, Self::Owner)
    }
}

/// Reason a request requires explicit `Ask` approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskReason {
    ExplicitAsk,
    NewThingOnProtectedGrant,
    /// The principal's [`CriticalRule::AskFirst`] makes every request on a
    /// `SafetyClass::Critical` schema wait for a person's approval.
    CriticalAskFirst,
}

impl fmt::Display for AskReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExplicitAsk => write!(f, "grant requires explicit human approval"),
            Self::NewThingOnProtectedGrant => {
                write!(
                    f,
                    "newly mounted Thing matched non-pinned grant on protected schema or follow_new=false"
                )
            }
            Self::CriticalAskFirst => {
                write!(f, "a person must approve this request on a Critical Thing first")
            }
        }
    }
}

/// Deterministic output of [`GrantTable::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantDecision {
    Allow {
        grant_id: Uuid,
        constraints: GrantConstraints,
    },
    Ask {
        grant_id: Uuid,
        reason: AskReason,
        constraints: GrantConstraints,
    },
    Deny(DenyReason),
}

/// Result of monotonic child delegation (`effective(child) = effective(parent) ∩ child_manifest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveChildGrants {
    pub bus_grants: Vec<Grant>,
    pub sandbox: Vec<SandboxCapability>,
    /// Additional parent -> child grant links (for cascading revocation across multiple covering parents).
    pub parent_links: Vec<(Uuid, Uuid)>,
}

struct GrantTableState {
    /// The pure grant state: evaluation, mutation, cascading revocation, delegation, epochs.
    kernel: KernelGrantState,
    /// Per-principal epoch senders. A sender is created on first use and is NEVER removed or
    /// replaced (including by `unregister_principal`), so a `watch::Receiver` obtained from
    /// `watch_epoch` keeps observing the authoritative epoch for the life of the process.
    /// Long-lived streams rely on this: comparing the watched epoch against the epoch a
    /// capability token was minted at is equivalent to re-verifying the token's live epoch.
    principal_epochs: HashMap<PrincipalId, watch::Sender<GrantEpoch>>,
}

impl GrantTableState {
    /// Publishes pure epoch bumps to the per-principal broadcast channels.
    fn publish_epochs(&mut self, bumps: &[(PrincipalId, GrantEpoch)]) {
        for (principal, epoch) in bumps {
            if let Some(tx) = self.principal_epochs.get(principal) {
                tx.send_replace(*epoch);
            } else {
                let (tx, _rx) = watch::channel(*epoch);
                self.principal_epochs.insert(principal.clone(), tx);
            }
        }
    }

    /// Ensures a broadcast channel exists for `principal`.
    fn ensure_epoch_channel(&mut self, principal: &PrincipalId) {
        let epoch = self.kernel.current_epoch(principal);
        self.principal_epochs
            .entry(principal.clone())
            .or_insert_with(|| watch::channel(epoch).0);
    }
}

/// Fail-closed in-memory Grant enforcement table.
///
/// This is the imperative shell around [`KernelGrantState`]: it owns the per-principal epoch
/// broadcast channels and the ephemeral token-signing key, and delegates every decision to
/// the pure core. Nothing about evaluation, mutation or delegation is duplicated here.
pub struct GrantTable {
    state: RwLock<GrantTableState>,
    /// Ephemeral per-process HMAC key generated from OS CSPRNG (never persisted to disk, M8).
    token_secret: [u8; 32],
}

impl fmt::Debug for GrantTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.state.read();
        f.debug_struct("GrantTable")
            .field("grant_count", &guard.kernel.grants().len())
            .field("policy_active", &guard.kernel.is_policy_active())
            .field("global_epoch", &guard.kernel.global_epoch())
            .finish()
    }
}

impl Default for GrantTable {
    fn default() -> Self {
        Self::new()
    }
}

impl GrantTable {
    /// Creates an empty fail-closed `GrantTable` with a CSPRNG ephemeral HMAC key (M8)
    /// and `policy_active = false` until a policy adapter registers (M2).
    pub fn new() -> Self {
        let mut token_secret = [0u8; 32];
        getrandom::fill(&mut token_secret)
            .expect("OS CSPRNG failed to generate ephemeral token secret");

        Self {
            state: RwLock::new(GrantTableState {
                kernel: KernelGrantState::new(),
                principal_epochs: HashMap::new(),
            }),
            token_secret,
        }
    }

    /// Bind the host's household role, classification and safety ceiling atomically.
    pub fn register_household(&self, principal: PrincipalId, role: crate::household::PrincipalRole) {
        let mut guard = self.state.write();
        guard.kernel.register_household(principal.clone(), role);
        guard.ensure_epoch_channel(&principal);
    }

    pub fn household_role(&self, principal: &PrincipalId) -> Option<crate::household::PrincipalRole> {
        self.state.read().kernel.household_role(principal)
    }

    /// Registers a principal's authoritative [`PrincipalKind`] and fixed [`SubscriberClass`] (C3, C4, C5).
    ///
    /// Enforces that `PrincipalKind::LlmAgent` always receives `SubscriberClass::Agent`.
    pub fn register_principal(
        &self,
        principal: PrincipalId,
        kind: PrincipalKind,
        subscriber_class: SubscriberClass,
    ) {
        let mut guard = self.state.write();
        guard
            .kernel
            .register_principal(principal.clone(), kind, subscriber_class);
        guard.ensure_epoch_channel(&principal);
    }

    /// Returns the registered [`PrincipalKind`] for `principal`, defaulting fail-safely to
    /// [`PrincipalKind::Adapter`] (never `Human`).
    pub fn principal_kind(&self, principal: &PrincipalId) -> PrincipalKind {
        self.state.read().kernel.principal_kind(principal)
    }

    /// Returns the fixed [`SubscriberClass`] for `principal` (defaults to `Standard` if unregistered).
    pub fn subscriber_class(&self, principal: &PrincipalId) -> SubscriberClass {
        self.state.read().kernel.subscriber_class(principal)
    }

    /// Returns `Some(SubscriberClass)` if `principal` was explicitly registered.
    pub fn registered_subscriber_class(&self, principal: &PrincipalId) -> Option<SubscriberClass> {
        self.state
            .read()
            .kernel
            .registered_subscriber_class(principal)
    }

    /// Returns the registered [`PrincipalKind`] and, when `principal` is explicitly
    /// registered, its fixed [`SubscriberClass`], under a single state read guard.
    ///
    /// Equivalent to calling [`Self::principal_kind`] and [`Self::registered_subscriber_class`]
    /// back to back: an unregistered principal defaults fail-safely to
    /// [`PrincipalKind::Adapter`] (never `Human`) and reports no registered subscriber class.
    pub(crate) fn principal_meta(
        &self,
        principal: &PrincipalId,
    ) -> (PrincipalKind, Option<SubscriberClass>) {
        self.state.read().kernel.principal_meta(principal)
    }

    /// Returns `true` if `principal` is explicitly registered in the table.
    pub fn is_principal_registered(&self, principal: &PrincipalId) -> bool {
        self.state.read().kernel.is_principal_registered(principal)
    }

    /// Removes a stopped non-root adapter's registration and parent/child links so the name
    /// can be cleanly reused, while preserving `principal_epochs` so old tokens stay invalid.
    pub(crate) fn unregister_principal(&self, principal: &PrincipalId) {
        if principal.is_root() {
            return;
        }
        self.state.write().kernel.unregister_principal(principal);
    }

    /// Clears any stale parent link when starting a top-level root adapter.
    pub(crate) fn clear_parent_link(&self, principal: &PrincipalId) {
        self.state.write().kernel.clear_parent_link(principal);
    }

    /// Returns `true` if `principal` currently holds any grants (including expired/Deny).
    pub fn has_any_grants(&self, principal: &PrincipalId) -> bool {
        self.state.read().kernel.has_any_grants(principal)
    }

    /// Returns `true` when **any** non-root principal holds a live (non-expired)
    /// `GrantEffect::Allow` grant for [`BusAction::Approve`].
    ///
    /// This is the whole-table sweep a first-admin latch needs. [`Self::list_for_principal`]
    /// can only answer for a principal the caller already knows, so a caller whose own
    /// bookkeeping was lost — a deleted state file, a restored backup — would otherwise see an
    /// empty household and be willing to bootstrap a *second* first admin. This answers from the
    /// live table alone, with no caller-supplied candidate set.
    #[must_use]
    pub fn has_any_non_root_admin(&self) -> bool {
        let now = Utc::now();
        self.state.read().kernel.grants().iter().any(|grant| {
            !grant.principal.is_root()
                && grant.action == BusAction::Approve
                && grant.effect == GrantEffect::Allow
                && !grant.is_expired(now)
        })
    }

    /// Marks whether a policy adapter / approval handler is currently active.
    ///
    /// When set to `false` (policy adapter absent, crashed, or removed), the core keeps
    /// enforcing the last compiled grants and fails closed on `Ask` and unknowns.
    pub fn set_policy_active(&self, active: bool) {
        self.state.write().kernel.set_policy_active(active);
    }

    /// Lets the host's own `principal` read (only read) Critical Things mounted after its
    /// grants were written, under those grants. Acting on them, or speaking for them, keeps the
    /// newly-mounted protection. Only the host calls this, for its own parts that must see every
    /// Thing (the routines engine); people, agents and other adapters never get it.
    pub fn allow_reading_new_critical(&self, principal: PrincipalId) {
        self.state.write().kernel.allow_reading_new_critical(principal);
    }

    /// Whether the host let `principal` read Critical Things mounted after its grants.
    pub fn reads_new_critical(&self, principal: &PrincipalId) -> bool {
        self.state.read().kernel.reads_new_critical(principal)
    }

    /// Lets the host's own `principal` send a request for the one who asked it, decided as
    /// that person's request (decision 0008, [`crate::EventBus::request_for_caller`]). Only the
    /// host calls this, for its own parts that change Things because a person asked them to
    /// (the routines engine, the helpers' groups); people, agents and other adapters never get it.
    pub fn allow_acting_for_callers(&self, principal: PrincipalId) {
        self.state.write().kernel.allow_acting_for_callers(principal);
    }

    /// Whether `principal` may send a request for the one who asked it.
    pub fn acts_for_callers(&self, principal: &PrincipalId) -> bool {
        self.state.read().kernel.acts_for_callers(principal)
    }

    /// Sets what `principal` may do with Critical Things (see [`CriticalRule`]).
    /// Only the host calls this, from the household role it gave a person or from what one of
    /// its own parts is for.
    pub fn set_critical_rule(&self, principal: PrincipalId, rule: CriticalRule) {
        self.state
            .write()
            .kernel
            .set_critical_rule(principal, rule);
    }

    /// The rule the host set for `principal`, if any.
    pub fn critical_rule(&self, principal: &PrincipalId) -> Option<CriticalRule> {
        self.state.read().kernel.critical_rule(principal)
    }

    /// Names the kinds of Thing every [`CriticalRule`] covers whatever their schema's safety
    /// class (see [`crate::kernel::KernelGrantState::set_protected_kinds`]). Only the host calls
    /// this.
    pub fn set_protected_kinds<K: Into<String>>(&self, kinds: impl IntoIterator<Item = K>) {
        self.state
            .write()
            .kernel
            .set_protected_kinds(kinds.into_iter().map(Into::into));
    }

    /// Whether `schema` is one of the kinds the host protects whatever its safety class.
    pub fn is_protected_kind(&self, schema: &SchemaName) -> bool {
        self.state.read().kernel.is_protected_kind(schema)
    }

    /// Whether `principal` acts with the owner's authority: the hub's own principal, or one the
    /// host gave [`CriticalRule::Owner`].
    pub fn acts_as_owner(&self, principal: &PrincipalId) -> bool {
        principal.is_root()
            || self.critical_rule(principal) == Some(CriticalRule::Owner)
    }

    /// Returns whether a policy adapter is currently active.
    pub fn is_policy_active(&self) -> bool {
        self.state.read().kernel.is_policy_active()
    }

    /// Returns `true` if `principal` is a registered policy adapter.
    pub fn is_policy_principal(&self, principal: &PrincipalId) -> bool {
        self.state.read().kernel.is_policy_principal(principal)
    }

    /// Registers a principal as a policy adapter so self-elevation checks apply to it
    /// and marks `policy_active = true`.
    pub fn register_policy_principal(&self, principal: PrincipalId) {
        self.state.write().kernel.register_policy_principal(principal);
    }

    /// Unregisters a stopped policy adapter; transitions to fail-closed (`policy_active = false`)
    /// if no policy adapters remain registered.
    pub fn unregister_policy_principal(&self, principal: &PrincipalId) {
        self.state
            .write()
            .kernel
            .unregister_policy_principal(principal);
    }

    /// Adds a grant to the table, enforcing policy-adapter self-elevation prevention.
    ///
    /// A policy adapter can NEVER grant or widen permissions for itself or for root;
    /// only `PrincipalId::root()` can modify a policy adapter's grants.
    pub fn add_grant(&self, grant: Grant) -> Result<Uuid, CoreError> {
        let principal = grant.principal.clone();
        let mut guard = self.state.write();
        // The clock is read under the guard, so the H3 ceiling is at least as late as the
        // grant becomes visible.
        let now = monotonic_utc_now();
        let id = guard.kernel.add_grant(grant, now)?;
        guard.ensure_epoch_channel(&principal);
        Ok(id)
    }

    /// Authenticated grant addition deriving `issued_by` strictly from `actor` (M2).
    pub fn add_grant_as(&self, actor: &PrincipalId, grant: Grant) -> Result<Uuid, CoreError> {
        let principal = grant.principal.clone();
        let mut guard = self.state.write();
        let now = monotonic_utc_now();
        let id = guard.kernel.add_grant_as(actor, grant, now)?;
        guard.ensure_epoch_channel(&principal);
        Ok(id)
    }

    /// Atomically installs delegated child grants and records parent->child links
    /// for cascading revocation (H1).
    pub(crate) fn install_delegated_grants(
        &self,
        parent: &PrincipalId,
        child: &PrincipalId,
        effective: &EffectiveChildGrants,
    ) -> Result<(), CoreError> {
        let mut guard = self.state.write();
        guard
            .kernel
            .install_delegated_grants(parent, child, effective)?;
        guard.ensure_epoch_channel(child);
        Ok(())
    }

    /// Revokes a single grant by `grant_id`, cascading revocation to all transitively
    /// derived child grants (H1), and advancing `GrantEpoch` for every affected principal.
    pub fn revoke_grant(&self, grant_id: Uuid, actor: &PrincipalId) -> Result<GrantEpoch, CoreError> {
        let mut guard = self.state.write();
        let (epoch, bumps) = guard.kernel.revoke_grant_detailed(grant_id, actor)?;
        guard.publish_epochs(&bumps);
        Ok(epoch)
    }

    /// Revokes all grants for `principal`, cascading revocation to all derived child
    /// grants (H1) and advancing `GrantEpoch` for every affected principal.
    pub fn revoke_all_for_principal(
        &self,
        principal: &PrincipalId,
        actor: &PrincipalId,
    ) -> Result<GrantEpoch, CoreError> {
        let mut guard = self.state.write();
        let (epoch, bumps) = guard.kernel.revoke_all_for_principal_detailed(principal, actor)?;
        guard.publish_epochs(&bumps);
        Ok(epoch)
    }

    /// Adds an explicit `Deny` grant, propagates it to all transitive child principals (H1),
    /// and advances `GrantEpoch` for all affected principals so live streams/tokens terminate.
    pub fn add_revoking_deny(&self, deny_grant: Grant) -> Result<GrantEpoch, CoreError> {
        // Identity is drawn here, in the shell; the propagation decision is pure.
        let mut ids = IdGen::from_uuid(Uuid::now_v7());
        let mut guard = self.state.write();
        let now = monotonic_utc_now();
        let (epoch, bumps) = guard
            .kernel
            .add_revoking_deny_detailed(deny_grant, &mut ids, now)?;
        guard.publish_epochs(&bumps);
        Ok(epoch)
    }

    /// Returns the current `GrantEpoch` for `principal`.
    pub fn current_epoch(&self, principal: &PrincipalId) -> GrantEpoch {
        self.state.read().kernel.current_epoch(principal)
    }

    /// Subscribes to `GrantEpoch` updates for `principal` so live streams terminate on revocation.
    pub fn watch_epoch(&self, principal: &PrincipalId) -> watch::Receiver<GrantEpoch> {
        let mut guard = self.state.write();
        guard.ensure_epoch_channel(principal);
        guard
            .principal_epochs
            .get(principal)
            .expect("channel ensured above")
            .subscribe()
    }

    /// Lists all non-expired grants owned by `principal`.
    pub fn list_for_principal(&self, principal: &PrincipalId) -> Vec<Grant> {
        let now = Utc::now();
        self.state.read().kernel.list_for_principal(principal, now)
    }

    /// Deterministic fail-closed evaluation of a bus action against the compiled grant table.
    pub fn evaluate(&self, req: &GrantCheck<'_>) -> GrantDecision {
        self.state.read().kernel.evaluate(req)
    }

    /// Evaluates a grant check across the principal AND its full parent/ancestor chain (H1),
    /// returning every `(owner_principal, grant_id, RateLimit)` from all matching grants across
    /// child and ancestors so the bus enforces all overlapping rate buckets atomically (M1, H1).
    pub(crate) fn evaluate_with_limits(
        &self,
        req: &GrantCheck<'_>,
    ) -> (GrantDecision, Vec<(PrincipalId, Uuid, RateLimit)>) {
        self.state.read().kernel.evaluate_with_limits(req)
    }

    /// Monotonic child delegation: computes `effective(child) = effective(parent) ∩ child_manifest` (H1).
    ///
    /// The decision is the pure core's; only the clock and the identity seed are drawn here.
    pub fn delegate_for_child<P: PathLookup + ?Sized>(
        &self,
        parent: &PrincipalId,
        child: &PrincipalId,
        requested_bus_grants: &[Grant],
        requested_sandbox: &[SandboxCapability],
        parent_sandbox: &[SandboxCapability],
        tree: &P,
    ) -> Result<EffectiveChildGrants, CoreError> {
        let now = Utc::now();
        let mut ids = IdGen::from_uuid(Uuid::now_v7());
        self.state.read().kernel.delegate_for_child(
            parent,
            child,
            requested_bus_grants,
            requested_sandbox,
            parent_sandbox,
            tree,
            now,
            &mut ids,
        )
    }

    /// Mints a short-lived `StreamCapabilityToken` bound to `(principal, current_epoch, target, schema, expires_at)`.
    pub fn mint_stream_token(
        &self,
        principal: &PrincipalId,
        target: GrantTarget,
        schema: SchemaPattern,
        ttl_secs: u64,
    ) -> Result<StreamCapabilityToken, CoreError> {
        let active = self.list_for_principal(principal);
        if !principal.is_root() && active.iter().all(|g| g.effect == GrantEffect::Deny) {
            return Err(CoreError::Denied(format!(
                "principal '{principal}' has no active grants to mint a capability token"
            )));
        }

        let grant_epoch = self.current_epoch(principal);
        let clamped_ttl = ttl_secs.clamp(1, 86_400 * 30) as i64;
        let expires_at = Utc::now() + Duration::seconds(clamped_ttl);

        let mut token = StreamCapabilityToken {
            token_id: Uuid::now_v7(),
            principal: principal.clone(),
            grant_epoch,
            target,
            schema,
            expires_at,
            signature: String::new(),
        };
        token.signature = self.sign_token(&token);
        Ok(token)
    }

    /// Verifies a `StreamCapabilityToken`'s HMAC signature (constant-time, M8), TTL, and live `GrantEpoch`.
    pub fn verify_stream_token(&self, token: &StreamCapabilityToken) -> Result<(), CoreError> {
        self.verify_signature(token)?;
        if Utc::now() >= token.expires_at {
            return Err(CoreError::InvalidToken("token expired".to_string()));
        }
        self.verify_epoch(token)
    }

    /// Verifies a `StreamCapabilityToken`'s HMAC signature and live `GrantEpoch` **without**
    /// enforcing the token TTL.
    ///
    /// Used by long-lived streams that were already TTL-validated when they attached. Such a
    /// stream's lifetime is bounded by live grant revocation (its per-principal `GrantEpoch`),
    /// never by the short TTL of the capability token it attached with — otherwise a healthy
    /// stream silently dies the moment its own token expires, and the failure is indistinguishable
    /// from a real revocation.
    pub fn verify_stream_token_live(
        &self,
        token: &StreamCapabilityToken,
    ) -> Result<(), CoreError> {
        self.verify_signature(token)?;
        self.verify_epoch(token)
    }

    fn verify_signature(&self, token: &StreamCapabilityToken) -> Result<(), CoreError> {
        let expected_tag = self.sign_token_raw(token);
        let provided_tag = URL_SAFE_NO_PAD
            .decode(&token.signature)
            .map_err(|_| CoreError::InvalidToken("invalid signature encoding".to_string()))?;

        // M8: Constant-time HMAC comparison via subtle::ConstantTimeEq.
        if provided_tag.len() != expected_tag.len()
            || !bool::from(provided_tag.as_slice().ct_eq(&expected_tag[..]))
        {
            return Err(CoreError::InvalidToken("invalid signature".to_string()));
        }
        Ok(())
    }

    fn verify_epoch(&self, token: &StreamCapabilityToken) -> Result<(), CoreError> {
        let current = self.current_epoch(&token.principal);
        if token.grant_epoch != current {
            return Err(CoreError::InvalidToken(format!(
                "grant epoch mismatch: token epoch {} != current epoch {}",
                token.grant_epoch, current
            )));
        }
        Ok(())
    }

    /// Verifies a `StreamCapabilityToken` AND enforces its `(target, schema)` scope (M8).
    pub fn verify_stream_token_for(
        &self,
        token: &StreamCapabilityToken,
        thing_id: ThingId,
        path: &Path,
        schema: &SchemaName,
    ) -> Result<(), CoreError> {
        self.verify_stream_token(token)?;
        if !token.allows_event(thing_id, path, schema) {
            return Err(CoreError::Denied(format!(
                "capability token scope does not cover path '{path}' and schema '{schema}'"
            )));
        }
        Ok(())
    }

    fn sign_token_raw(&self, token: &StreamCapabilityToken) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(&self.token_secret).expect("HMAC accepts any key length");
        mac.update(&token.signing_payload());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    fn sign_token(&self, token: &StreamCapabilityToken) -> String {
        URL_SAFE_NO_PAD.encode(self.sign_token_raw(token))
    }
}

impl GrantEvaluator for GrantTable {
    fn evaluate_check_with_limits(
        &self,
        req: &GrantCheck<'_>,
    ) -> (GrantDecision, Vec<(PrincipalId, Uuid, RateLimit)>) {
        self.evaluate_with_limits(req)
    }
    fn principal_meta_of(
        &self,
        principal: &PrincipalId,
    ) -> (PrincipalKind, Option<SubscriberClass>) {
        self.principal_meta(principal)
    }
}

impl GrantEvaluator for Arc<GrantTable> {
    fn evaluate_check_with_limits(
        &self,
        req: &GrantCheck<'_>,
    ) -> (GrantDecision, Vec<(PrincipalId, Uuid, RateLimit)>) {
        GrantTable::evaluate_with_limits(self, req)
    }
    fn principal_meta_of(
        &self,
        principal: &PrincipalId,
    ) -> (PrincipalKind, Option<SubscriberClass>) {
        GrantTable::principal_meta(self, principal)
    }
}
