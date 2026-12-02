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
//!    downgrades to `Ask` (or `Deny` if the policy adapter is inactive).
//! 6. **Default `Deny`:** if no grant matches, access is denied.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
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
use crate::path::{monotonic_utc_now, Path, PathGlob, PathTree, ThingId};
use crate::route::RouteFilter;
use crate::schema::{SafetyClass, SchemaName, SchemaPattern, SubscriberClass};

type HmacSha256 = Hmac<Sha256>;

/// A principal in Totem, identified by a `Path` (e.g. `/principals/root`, `/adapters/http`).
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
                    .filter(|ch| p.iter().any(|ph| host_pattern_covers(ph, ch)))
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

fn host_pattern_covers(parent: &str, child: &str) -> bool {
    if parent == "*" || parent == child {
        return true;
    }
    if let Some(suffix) = parent.strip_prefix("*.") {
        return child == suffix || child.ends_with(&format!(".{suffix}"));
    }
    false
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
    pub fn is_subset_of(&self, parent: &GrantTarget, tree: &PathTree) -> bool {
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
    pub fn may_overlap(&self, other: &GrantTarget, tree: &PathTree) -> bool {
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

fn schema_patterns_may_overlap(a: &SchemaPattern, b: &SchemaPattern) -> bool {
    match (a, b) {
        (SchemaPattern::Any, _) | (_, SchemaPattern::Any) => true,
        (SchemaPattern::Family(fa), SchemaPattern::Family(fb)) => fa == fb,
        (SchemaPattern::Family(f), SchemaPattern::Exact(e))
        | (SchemaPattern::Exact(e), SchemaPattern::Family(f)) => e.family() == f,
        (SchemaPattern::Exact(ea), SchemaPattern::Exact(eb)) => ea == eb,
    }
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
    /// to `Ask` under non-pinned grants regardless of `follow_new`.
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
    /// Encodes the token as a compact opaque Bearer string (`totem_cap_<base64url>`).
    pub fn encode_bearer(&self) -> Result<String, CoreError> {
        let json = serde_json::to_vec(self)
            .map_err(|e| CoreError::InvalidToken(format!("serialization failed: {e}")))?;
        Ok(format!("totem_cap_{}", URL_SAFE_NO_PAD.encode(json)))
    }

    /// Decodes a Bearer token string produced by [`Self::encode_bearer`].
    pub fn decode_bearer(raw: &str) -> Result<Self, CoreError> {
        let encoded = raw
            .strip_prefix("totem_cap_")
            .ok_or_else(|| CoreError::InvalidToken("missing 'totem_cap_' prefix".to_string()))?;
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
    pub fn allows_filter(&self, filter: &RouteFilter, paths: &PathTree) -> bool {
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
    EphemeralRestricted,
    ExplicitDeny { grant_id: Uuid },
    TaintedLlmBlocked { grant_id: Uuid },
    MaxHopsExceeded { grant_id: Uuid, max_hops: u8 },
    PolicyUnavailable,
    NoMatchingGrant,
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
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
        }
    }
}

/// Reason a request requires explicit `Ask` approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskReason {
    ExplicitAsk,
    NewThingOnProtectedGrant,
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

#[derive(Debug, Clone, Copy)]
struct PrincipalMeta {
    kind: PrincipalKind,
    subscriber_class: SubscriberClass,
}

/// Effect rank used as the final tie-breaker of grant specificity ordering.
fn effect_rank(effect: GrantEffect) -> u8 {
    match effect {
        GrantEffect::Allow => 0u8,
        GrantEffect::Ask => 1u8,
        GrantEffect::Deny => 2u8,
    }
}

/// A grant plus its precomputed evaluation keys, as stored in the per-principal index.
///
/// The keys are exactly the ones [`compare_grant_specificity`] derives from a `Grant`, so
/// winner selection on the evaluation hot path never calls `GrantTarget::specificity()`,
/// `PathGlob::segments()` or `SchemaPattern::specificity()`.
struct IndexedGrant {
    grant: Arc<Grant>,
    /// Precomputed `GrantTarget::specificity()`.
    target_specificity: (u8, u8, usize, usize, usize),
    /// Precomputed `SchemaPattern::specificity()`.
    schema_specificity: u8,
    /// Precomputed [`effect_rank`] of `grant.effect`.
    effect_rank: u8,
}

impl IndexedGrant {
    fn new(grant: Arc<Grant>) -> Self {
        let target_specificity = grant.target.specificity();
        let schema_specificity = grant.schema.specificity();
        let effect_rank = effect_rank(grant.effect);
        Self {
            grant,
            target_specificity,
            schema_specificity,
            effect_rank,
        }
    }

    /// Ordering identical to [`compare_grant_specificity`], from precomputed keys.
    fn cmp_specificity(&self, other: &Self) -> std::cmp::Ordering {
        self.target_specificity
            .cmp(&other.target_specificity)
            .then_with(|| self.schema_specificity.cmp(&other.schema_specificity))
            .then_with(|| self.effect_rank.cmp(&other.effect_rank))
    }
}

struct GrantTableState {
    /// Flat list in insertion order; source of truth for listing and revocation.
    grants: Vec<Arc<Grant>>,
    /// Per-principal index over `grants`, each list in the same insertion order as `grants`,
    /// so evaluation scans only the grants owned by the evaluated principal and still sees
    /// them in the order the flat list would have produced.
    by_principal: HashMap<PrincipalId, Vec<IndexedGrant>>,
    policy_active: bool,
    policy_principals: Vec<PrincipalId>,
    principals: HashMap<PrincipalId, PrincipalMeta>,
    /// Per-principal epoch senders. A sender is created on first use and is NEVER removed or
    /// replaced (including by `unregister_principal`), so a `watch::Receiver` obtained from
    /// `watch_epoch` keeps observing the authoritative epoch for the life of the process.
    /// Long-lived streams rely on this: comparing the watched epoch against the epoch a
    /// capability token was minted at is equivalent to re-verifying the token's live epoch.
    principal_epochs: HashMap<PrincipalId, watch::Sender<GrantEpoch>>,
    /// Maps parent grant ID -> derived child grant IDs for cascading revocation (H1).
    derived_grants: HashMap<Uuid, Vec<Uuid>>,
    /// Maps parent principal -> child principals for cascading Deny propagation (H1).
    child_principals: HashMap<PrincipalId, Vec<PrincipalId>>,
    /// Maps child principal -> parent principal for runtime full-ancestry evaluation (H1).
    parent_of: HashMap<PrincipalId, PrincipalId>,
}

impl GrantTableState {
    /// Appends `grant` to the flat list AND the per-principal index, keeping both in sync
    /// and preserving insertion order in each.
    fn push_grant(&mut self, grant: Grant) {
        let grant = Arc::new(grant);
        let indexed = IndexedGrant::new(Arc::clone(&grant));
        let principal = grant.principal.clone();
        self.grants.push(grant);
        self.by_principal.entry(principal).or_default().push(indexed);
    }

    /// Drops every indexed grant whose id appears in `ids`, keeping the index in sync with a
    /// flat-list removal of exactly those ids.
    fn prune_index(&mut self, ids: &HashSet<Uuid>) {
        if ids.is_empty() {
            return;
        }
        for list in self.by_principal.values_mut() {
            if list.iter().any(|indexed| ids.contains(&indexed.grant.id)) {
                list.retain(|indexed| !ids.contains(&indexed.grant.id));
            }
        }
        // Drop principals that no longer hold any grant so a long-lived table cannot
        // accumulate one empty entry per churned principal (child adapters, per-client
        // principals).
        self.by_principal.retain(|_, list| !list.is_empty());
    }
}

/// Fail-closed in-memory Grant enforcement table.
pub struct GrantTable {
    state: RwLock<GrantTableState>,
    global_epoch: AtomicU64,
    /// Ephemeral per-process HMAC key generated from OS CSPRNG (never persisted to disk, M8).
    token_secret: [u8; 32],
}

impl fmt::Debug for GrantTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.state.read();
        f.debug_struct("GrantTable")
            .field("grant_count", &guard.grants.len())
            .field("policy_active", &guard.policy_active)
            .field("global_epoch", &self.global_epoch.load(Ordering::Relaxed))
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

        let mut principals = HashMap::new();
        principals.insert(
            PrincipalId::root(),
            PrincipalMeta {
                kind: PrincipalKind::Human,
                subscriber_class: SubscriberClass::Standard,
            },
        );

        Self {
            state: RwLock::new(GrantTableState {
                grants: Vec::new(),
                by_principal: HashMap::new(),
                // M2: Start fail-closed on Ask until a policy adapter registers.
                policy_active: false,
                policy_principals: Vec::new(),
                principals,
                principal_epochs: HashMap::new(),
                derived_grants: HashMap::new(),
                child_principals: HashMap::new(),
                parent_of: HashMap::new(),
            }),
            global_epoch: AtomicU64::new(1),
            token_secret,
        }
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
        let fixed_class = if kind == PrincipalKind::LlmAgent {
            SubscriberClass::Agent
        } else {
            subscriber_class
        };
        let mut guard = self.state.write();
        guard.principals.insert(
            principal.clone(),
            PrincipalMeta {
                kind,
                subscriber_class: fixed_class,
            },
        );
        guard
            .principal_epochs
            .entry(principal)
            .or_insert_with(|| watch::channel(GrantEpoch(1)).0);
    }

    /// Returns the registered [`PrincipalKind`] for `principal`, defaulting fail-safely to
    /// [`PrincipalKind::Adapter`] (never `Human`).
    pub fn principal_kind(&self, principal: &PrincipalId) -> PrincipalKind {
        self.state
            .read()
            .principals
            .get(principal)
            .map(|m| m.kind)
            .unwrap_or(PrincipalKind::Adapter)
    }

    /// Returns the fixed [`SubscriberClass`] for `principal` (defaults to `Standard` if unregistered).
    pub fn subscriber_class(&self, principal: &PrincipalId) -> SubscriberClass {
        self.state
            .read()
            .principals
            .get(principal)
            .map(|m| m.subscriber_class)
            .unwrap_or(SubscriberClass::Standard)
    }

    /// Returns `Some(SubscriberClass)` if `principal` was explicitly registered.
    pub fn registered_subscriber_class(&self, principal: &PrincipalId) -> Option<SubscriberClass> {
        self.state
            .read()
            .principals
            .get(principal)
            .map(|m| m.subscriber_class)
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
        let guard = self.state.read();
        match guard.principals.get(principal) {
            Some(meta) => (meta.kind, Some(meta.subscriber_class)),
            None => (PrincipalKind::Adapter, None),
        }
    }

    /// Returns `true` if `principal` is explicitly registered in the table.
    pub fn is_principal_registered(&self, principal: &PrincipalId) -> bool {
        self.state.read().principals.contains_key(principal)
    }

    /// Removes a stopped non-root adapter's registration and parent/child links so the name
    /// can be cleanly reused, while preserving `principal_epochs` so old tokens stay invalid.
    pub(crate) fn unregister_principal(&self, principal: &PrincipalId) {
        if principal.is_root() {
            return;
        }
        let mut guard = self.state.write();
        guard.principals.remove(principal);
        if let Some(parent) = guard.parent_of.remove(principal) {
            if let Some(siblings) = guard.child_principals.get_mut(&parent) {
                siblings.retain(|c| c != principal);
            }
        }
    }

    /// Clears any stale parent link when starting a top-level root adapter.
    pub(crate) fn clear_parent_link(&self, principal: &PrincipalId) {
        let mut guard = self.state.write();
        if let Some(parent) = guard.parent_of.remove(principal) {
            if let Some(siblings) = guard.child_principals.get_mut(&parent) {
                siblings.retain(|c| c != principal);
            }
        }
    }

    /// Returns `true` if `principal` currently holds any grants (including expired/Deny).
    pub fn has_any_grants(&self, principal: &PrincipalId) -> bool {
        self.state
            .read()
            .grants
            .iter()
            .any(|g| &g.principal == principal)
    }

    /// Marks whether a policy adapter / approval handler is currently active.
    ///
    /// When set to `false` (policy adapter absent, crashed, or removed), the core keeps
    /// enforcing the last compiled grants and fails closed on `Ask` and unknowns.
    pub fn set_policy_active(&self, active: bool) {
        self.state.write().policy_active = active;
    }

    /// Returns whether a policy adapter is currently active.
    pub fn is_policy_active(&self) -> bool {
        self.state.read().policy_active
    }

    /// Returns `true` if `principal` is a registered policy adapter.
    pub fn is_policy_principal(&self, principal: &PrincipalId) -> bool {
        self.state.read().policy_principals.contains(principal)
    }

    /// Registers a principal as a policy adapter so self-elevation checks apply to it
    /// and marks `policy_active = true`.
    pub fn register_policy_principal(&self, principal: PrincipalId) {
        let mut guard = self.state.write();
        if !guard.policy_principals.contains(&principal) {
            guard.policy_principals.push(principal);
        }
        guard.policy_active = true;
    }

    /// Unregisters a stopped policy adapter; transitions to fail-closed (`policy_active = false`)
    /// if no policy adapters remain registered.
    pub fn unregister_policy_principal(&self, principal: &PrincipalId) {
        let mut guard = self.state.write();
        guard.policy_principals.retain(|p| p != principal);
        if guard.policy_principals.is_empty() {
            guard.policy_active = false;
        }
    }

    /// Adds a grant to the table, enforcing policy-adapter self-elevation prevention.
    ///
    /// A policy adapter can NEVER grant or widen permissions for itself or for root;
    /// only `PrincipalId::root()` can modify a policy adapter's grants.
    pub fn add_grant(&self, grant: Grant) -> Result<Uuid, CoreError> {
        let mut guard = self.state.write();
        Self::check_grant_mutation_allowed(&guard, &grant.issued_by, &grant.principal)?;
        let id = grant.id;
        let principal = grant.principal.clone();
        if let Some(parent_id) = grant.parent_grant_id {
            guard.derived_grants.entry(parent_id).or_default().push(id);
        }
        guard.push_grant(grant);
        guard
            .principal_epochs
            .entry(principal)
            .or_insert_with(|| watch::channel(GrantEpoch(1)).0);
        Ok(id)
    }

    /// Authenticated grant addition deriving `issued_by` strictly from `actor` (M2).
    pub fn add_grant_as(&self, actor: &PrincipalId, mut grant: Grant) -> Result<Uuid, CoreError> {
        let mut guard = self.state.write();
        if !actor.is_root() && !guard.policy_principals.contains(actor) {
            return Err(CoreError::Denied(format!(
                "principal '{actor}' is not authorized to add grants"
            )));
        }
        grant.issued_by = actor.clone();
        Self::check_grant_mutation_allowed(&guard, actor, &grant.principal)?;
        let id = grant.id;
        let principal = grant.principal.clone();
        if let Some(parent_id) = grant.parent_grant_id {
            guard.derived_grants.entry(parent_id).or_default().push(id);
        }
        guard.push_grant(grant);
        guard
            .principal_epochs
            .entry(principal)
            .or_insert_with(|| watch::channel(GrantEpoch(1)).0);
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
        for grant in &effective.bus_grants {
            if grant.principal != *child {
                return Err(CoreError::Denied(format!(
                    "delegated grant principal '{}' does not match child '{child}'",
                    grant.principal
                )));
            }
            if grant.principal.is_root() || guard.policy_principals.contains(&grant.principal) {
                return Err(CoreError::PolicySelfElevation(format!(
                    "cannot delegate grants onto protected principal '{}'",
                    grant.principal
                )));
            }
        }

        if parent == child {
            return Err(CoreError::Denied(format!(
                "principal '{child}' cannot be its own parent"
            )));
        }

        let child_list = guard.child_principals.entry(parent.clone()).or_default();
        if !child_list.contains(child) {
            child_list.push(child.clone());
        }
        guard.parent_of.insert(child.clone(), parent.clone());

        for grant in &effective.bus_grants {
            if let Some(pid) = grant.parent_grant_id {
                guard
                    .derived_grants
                    .entry(pid)
                    .or_default()
                    .push(grant.id);
            }
            guard.push_grant(grant.clone());
        }
        for &(parent_gid, child_gid) in &effective.parent_links {
            let children = guard.derived_grants.entry(parent_gid).or_default();
            if !children.contains(&child_gid) {
                children.push(child_gid);
            }
        }
        guard
            .principal_epochs
            .entry(child.clone())
            .or_insert_with(|| watch::channel(GrantEpoch(1)).0);
        Ok(())
    }

    fn check_grant_mutation_allowed(
        guard: &GrantTableState,
        actor: &PrincipalId,
        target_principal: &PrincipalId,
    ) -> Result<(), CoreError> {
        if !actor.is_root() {
            if target_principal == actor && guard.policy_principals.contains(actor) {
                return Err(CoreError::PolicySelfElevation(format!(
                    "policy adapter '{actor}' cannot modify its own grants"
                )));
            }
            if target_principal.is_root() {
                return Err(CoreError::PolicySelfElevation(format!(
                    "principal '{actor}' cannot modify root grants"
                )));
            }
            if guard.policy_principals.contains(target_principal) {
                return Err(CoreError::PolicySelfElevation(format!(
                    "only root may modify grants for policy adapter '{target_principal}'"
                )));
            }
        }
        Ok(())
    }

    /// Revokes a single grant by `grant_id`, cascading revocation to all transitively
    /// derived child grants (H1), and advancing `GrantEpoch` for every affected principal.
    pub fn revoke_grant(&self, grant_id: Uuid, actor: &PrincipalId) -> Result<GrantEpoch, CoreError> {
        let mut guard = self.state.write();
        if !actor.is_root() && !guard.policy_principals.contains(actor) {
            return Err(CoreError::Denied(format!(
                "principal '{actor}' is not authorized to revoke grants"
            )));
        }
        let pos = guard
            .grants
            .iter()
            .position(|g| g.id == grant_id)
            .ok_or_else(|| CoreError::Denied(format!("grant '{grant_id}' not found")))?;

        let target_principal = guard.grants[pos].principal.clone();
        Self::check_grant_mutation_allowed(&guard, actor, &target_principal)?;

        // H1: BFS cascade-revoke all transitively derived child grants.
        let to_remove = Self::collect_cascade_grant_ids(&guard, &[grant_id]);
        let mut affected_principals: HashSet<PrincipalId> = HashSet::new();
        affected_principals.insert(target_principal.clone());
        for g in &guard.grants {
            if to_remove.contains(&g.id) {
                affected_principals.insert(g.principal.clone());
            }
        }

        guard.grants.retain(|g| !to_remove.contains(&g.id));
        guard.prune_index(&to_remove);
        for id in &to_remove {
            guard.derived_grants.remove(id);
        }

        let mut target_epoch = GrantEpoch(1);
        for p in affected_principals {
            let ep = self.bump_epoch_locked(&mut guard, &p);
            if p == target_principal {
                target_epoch = ep;
            }
        }
        Ok(target_epoch)
    }

    /// Revokes all grants for `principal`, cascading revocation to all derived child
    /// grants (H1) and advancing `GrantEpoch` for every affected principal.
    pub fn revoke_all_for_principal(
        &self,
        principal: &PrincipalId,
        actor: &PrincipalId,
    ) -> Result<GrantEpoch, CoreError> {
        let mut guard = self.state.write();
        if !actor.is_root() && !guard.policy_principals.contains(actor) {
            return Err(CoreError::Denied(format!(
                "principal '{actor}' is not authorized to revoke grants"
            )));
        }
        Self::check_grant_mutation_allowed(&guard, actor, principal)?;

        let root_ids: Vec<Uuid> = guard
            .grants
            .iter()
            .filter(|g| &g.principal == principal)
            .map(|g| g.id)
            .collect();
        let to_remove = Self::collect_cascade_grant_ids(&guard, &root_ids);

        let mut affected_principals: HashSet<PrincipalId> = HashSet::new();
        affected_principals.insert(principal.clone());
        for g in &guard.grants {
            if to_remove.contains(&g.id) {
                affected_principals.insert(g.principal.clone());
            }
        }

        guard
            .grants
            .retain(|g| &g.principal != principal && !to_remove.contains(&g.id));
        // Every grant dropped above is either owned by `principal` (all of which are seeds of
        // `to_remove`) or in `to_remove`, so pruning by id keeps the index exact.
        guard.prune_index(&to_remove);
        for id in &to_remove {
            guard.derived_grants.remove(id);
        }

        let mut target_epoch = GrantEpoch(1);
        for p in affected_principals {
            let ep = self.bump_epoch_locked(&mut guard, &p);
            if &p == principal {
                target_epoch = ep;
            }
        }
        Ok(target_epoch)
    }

    /// Adds an explicit `Deny` grant, propagates it to all transitive child principals (H1),
    /// and advances `GrantEpoch` for all affected principals so live streams/tokens terminate.
    pub fn add_revoking_deny(&self, mut deny_grant: Grant) -> Result<GrantEpoch, CoreError> {
        deny_grant.effect = GrantEffect::Deny;
        let principal = deny_grant.principal.clone();
        let parent_id = self.add_grant(deny_grant.clone())?;

        let mut guard = self.state.write();
        // Propagate Deny to all transitive child principals (H1).
        let mut queue = VecDeque::new();
        let mut visited_children = HashSet::new();
        queue.push_back(principal.clone());
        while let Some(curr) = queue.pop_front() {
            if let Some(children) = guard.child_principals.get(&curr).cloned() {
                for child in children {
                    if visited_children.insert(child.clone()) {
                        queue.push_back(child);
                    }
                }
            }
        }

        for child in &visited_children {
            let mut child_deny = deny_grant.clone();
            child_deny.id = Uuid::now_v7();
            child_deny.principal = child.clone();
            child_deny.parent_grant_id = Some(parent_id);
            guard
                .derived_grants
                .entry(parent_id)
                .or_default()
                .push(child_deny.id);
            guard.push_grant(child_deny);
            self.bump_epoch_locked(&mut guard, child);
        }

        Ok(self.bump_epoch_locked(&mut guard, &principal))
    }

    fn collect_cascade_grant_ids(guard: &GrantTableState, seeds: &[Uuid]) -> HashSet<Uuid> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        for &id in seeds {
            if visited.insert(id) {
                queue.push_back(id);
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(children) = guard.derived_grants.get(&curr) {
                for &child_id in children {
                    if visited.insert(child_id) {
                        queue.push_back(child_id);
                    }
                }
            }
        }
        visited
    }

    fn bump_epoch_locked(
        &self,
        guard: &mut GrantTableState,
        principal: &PrincipalId,
    ) -> GrantEpoch {
        let next = GrantEpoch(self.global_epoch.fetch_add(1, Ordering::SeqCst) + 1);
        if let Some(tx) = guard.principal_epochs.get(principal) {
            tx.send_replace(next);
        } else {
            let (tx, _rx) = watch::channel(next);
            guard.principal_epochs.insert(principal.clone(), tx);
        }
        next
    }

    /// Returns the current `GrantEpoch` for `principal`.
    pub fn current_epoch(&self, principal: &PrincipalId) -> GrantEpoch {
        let guard = self.state.read();
        guard
            .principal_epochs
            .get(principal)
            .map(|tx| *tx.borrow())
            .unwrap_or(GrantEpoch(1))
    }

    /// Subscribes to `GrantEpoch` updates for `principal` so live streams terminate on revocation.
    pub fn watch_epoch(&self, principal: &PrincipalId) -> watch::Receiver<GrantEpoch> {
        let mut guard = self.state.write();
        guard
            .principal_epochs
            .entry(principal.clone())
            .or_insert_with(|| watch::channel(GrantEpoch(1)).0)
            .subscribe()
    }

    /// Lists all non-expired grants owned by `principal`.
    pub fn list_for_principal(&self, principal: &PrincipalId) -> Vec<Grant> {
        let now = Utc::now();
        self.state
            .read()
            .grants
            .iter()
            .filter(|g| &g.principal == principal && !g.is_expired(now))
            .map(|g| (**g).clone())
            .collect()
    }

    /// Deterministic fail-closed evaluation of a bus action against the compiled grant table.
    pub fn evaluate(&self, req: &GrantCheck<'_>) -> GrantDecision {
        self.evaluate_with_limits(req).0
    }

    /// Evaluates a grant check across the principal AND its full parent/ancestor chain (H1),
    /// returning every `(owner_principal, grant_id, RateLimit)` from all matching grants across
    /// child and ancestors so the bus enforces all overlapping rate buckets atomically (M1, H1).
    pub(crate) fn evaluate_with_limits(
        &self,
        req: &GrantCheck<'_>,
    ) -> (GrantDecision, Vec<(PrincipalId, Uuid, RateLimit)>) {
        let guard = self.state.read();

        let (mut combined_decision, mut combined_limits) = Self::evaluate_single(&guard, req);
        if matches!(combined_decision, GrantDecision::Deny(_)) {
            return (combined_decision, Vec::new());
        }

        // H1: Walk the full ancestry chain (parent -> grandparent -> ...) on the exact same
        // GrantCheck, combining with strictest effect (Deny > Ask > Allow) and combined
        // constraints + rate limits across child AND every ancestor.
        //
        // Ancestry chains are short, so a Vec of ids borrowed from the state replaces the
        // HashSet and removes the per-step PrincipalId clone. `Vec::new()` does not allocate,
        // so a principal without a parent never allocates here.
        let mut visited: Vec<&PrincipalId> = Vec::new();
        let mut current: &PrincipalId = req.principal;

        while let Some(ancestor) = guard.parent_of.get(current) {
            // Cycle detection (including a chain looping back onto `req.principal`) is
            // fail-closed exactly as before.
            if ancestor == req.principal || visited.contains(&ancestor) {
                return (
                    GrantDecision::Deny(DenyReason::NoMatchingGrant),
                    Vec::new(),
                );
            }
            visited.push(ancestor);
            let ancestor_class = guard
                .principals
                .get(ancestor)
                .map(|m| m.subscriber_class)
                .unwrap_or(SubscriberClass::Standard);
            let effective_class = match (req.subscriber_class, ancestor_class) {
                (SubscriberClass::Storage, _) | (_, SubscriberClass::Storage) => {
                    SubscriberClass::Storage
                }
                (SubscriberClass::Agent, _) | (_, SubscriberClass::Agent) => {
                    SubscriberClass::Agent
                }
                _ => SubscriberClass::Standard,
            };
            let ancestor_req = GrantCheck {
                principal: ancestor,
                subscriber_class: effective_class,
                action: req.action,
                thing_id: req.thing_id,
                path: req.path,
                schema: req.schema,
                schema_ephemeral: req.schema_ephemeral,
                schema_safety: req.schema_safety,
                thing_mounted_at: req.thing_mounted_at,
                provenance: req.provenance,
                hop_count: req.hop_count,
                now: req.now,
            };

            let (anc_decision, anc_limits) = Self::evaluate_single(&guard, &ancestor_req);
            match anc_decision {
                GrantDecision::Deny(reason) => {
                    return (GrantDecision::Deny(reason), Vec::new());
                }
                GrantDecision::Ask {
                    grant_id: anc_gid,
                    reason: anc_reason,
                    constraints: anc_constraints,
                } => {
                    combined_limits.extend(anc_limits);
                    combined_decision = match combined_decision {
                        GrantDecision::Allow { constraints, .. } => GrantDecision::Ask {
                            grant_id: anc_gid,
                            reason: anc_reason,
                            constraints: constraints.intersect(&anc_constraints),
                        },
                        GrantDecision::Ask {
                            grant_id,
                            reason,
                            constraints,
                        } => {
                            let (best_gid, best_reason) = if reason == AskReason::ExplicitAsk {
                                (grant_id, reason)
                            } else if anc_reason == AskReason::ExplicitAsk {
                                (anc_gid, anc_reason)
                            } else {
                                (grant_id, reason)
                            };
                            GrantDecision::Ask {
                                grant_id: best_gid,
                                reason: best_reason,
                                constraints: constraints.intersect(&anc_constraints),
                            }
                        }
                        GrantDecision::Deny(r) => GrantDecision::Deny(r),
                    };
                }
                GrantDecision::Allow {
                    constraints: anc_constraints,
                    ..
                } => {
                    combined_limits.extend(anc_limits);
                    combined_decision = match combined_decision {
                        GrantDecision::Allow {
                            grant_id,
                            constraints,
                        } => GrantDecision::Allow {
                            grant_id,
                            constraints: constraints.intersect(&anc_constraints),
                        },
                        GrantDecision::Ask {
                            grant_id,
                            reason,
                            constraints,
                        } => GrantDecision::Ask {
                            grant_id,
                            reason,
                            constraints: constraints.intersect(&anc_constraints),
                        },
                        GrantDecision::Deny(r) => GrantDecision::Deny(r),
                    };
                }
            }
            current = ancestor;
        }

        // Deduplicate rate-limit buckets by (owner_principal, grant_id), keeping the FIRST
        // occurrence. With at most one bucket there is nothing to drop, so the pass (and its
        // set) is skipped entirely on the common path.
        if combined_limits.len() > 1 {
            let mut seen_buckets: HashSet<(PrincipalId, Uuid)> = HashSet::new();
            combined_limits.retain(|(owner, gid, _)| seen_buckets.insert((owner.clone(), *gid)));
        }

        (combined_decision, combined_limits)
    }

    fn evaluate_single(
        guard: &GrantTableState,
        req: &GrantCheck<'_>,
    ) -> (GrantDecision, Vec<(PrincipalId, Uuid, RateLimit)>) {
        // 1. Hard invariant (Invariant 11): ephemeral schemas can NEVER reach Storage or Agent.
        if req.action == BusAction::Receive
            && req.schema_ephemeral
            && matches!(
                req.subscriber_class,
                SubscriberClass::Storage | SubscriberClass::Agent
            )
        {
            return (GrantDecision::Deny(DenyReason::EphemeralRestricted), Vec::new());
        }

        // Only this principal's grants can match, in the same order the flat grant list
        // would have yielded them.
        let candidates = match guard.by_principal.get(req.principal) {
            Some(candidates) => candidates.as_slice(),
            None => {
                return (GrantDecision::Deny(DenyReason::NoMatchingGrant), Vec::new());
            }
        };

        // Single pass over the candidate grants: matching, monotone Deny, constraint
        // combination (M1), rate-bucket collection, and winner selection. Nothing is
        // collected into an intermediate Vec.
        let mut combined_constraints = GrantConstraints::default();
        let mut rate_limits: Option<Vec<(PrincipalId, Uuid, RateLimit)>> = None;
        let mut tainted_blocker: Option<Uuid> = None;
        let mut hops_blocker: Option<(Uuid, u8)> = None;
        let mut winner: Option<&IndexedGrant> = None;

        for indexed in candidates {
            let g = &*indexed.grant;
            if g.action != req.action
                || g.is_expired(req.now)
                || !g.target.matches(req.thing_id, req.path)
                || !g.schema.matches(req.schema)
            {
                continue;
            }

            // 2. Monotone Deny wins: cannot be carved out by a narrower Allow.
            // The first matching Deny grant in insertion order is the one reported.
            if g.effect == GrantEffect::Deny {
                return (
                    GrantDecision::Deny(DenyReason::ExplicitDeny { grant_id: g.id }),
                    Vec::new(),
                );
            }

            // 3. M1: Combine restrictive constraints across ALL matching grants (most restrictive wins!).
            combined_constraints = combined_constraints.intersect(&g.constraints);
            if g.constraints.deny_tainted_llm && tainted_blocker.is_none() {
                tainted_blocker = Some(g.id);
            }
            if let Some(mh) = g.constraints.max_hops {
                if req.hop_count > mh {
                    hops_blocker = match hops_blocker {
                        Some((id, prev)) if prev <= mh => Some((id, prev)),
                        _ => Some((g.id, mh)),
                    };
                }
            }
            if let Some(rl) = g.constraints.max_rate {
                rate_limits
                    .get_or_insert_with(Vec::new)
                    .push((g.principal.clone(), g.id, rl));
            }

            // 4. Most-specific Allow/Ask wins (Thing > ExactPath > PathGlob, then Schema,
            // then Ask > Allow). `Iterator::max_by` keeps the current element only when it
            // compares strictly `Greater`, so a later equal-or-more-specific grant replaces
            // the current winner (the LAST maximum wins, exactly as `max_by` does).
            winner = match winner {
                None => Some(indexed),
                Some(best) if best.cmp_specificity(indexed) != std::cmp::Ordering::Greater => {
                    Some(indexed)
                }
                Some(best) => Some(best),
            };
        }

        // No matching non-Deny grant at all: default deny.
        let Some(winner) = winner else {
            return (GrantDecision::Deny(DenyReason::NoMatchingGrant), Vec::new());
        };
        let winner = &*winner.grant;
        let rate_limits = rate_limits.unwrap_or_default();

        // Constraint check: deny_tainted_llm across ALL matching grants (Invariant 9, M1).
        if let Some(grant_id) = tainted_blocker {
            if req.provenance.is_tainted_llm() {
                return (
                    GrantDecision::Deny(DenyReason::TaintedLlmBlocked { grant_id }),
                    Vec::new(),
                );
            }
        }

        // Constraint check: max_hops across ALL matching grants (Invariant 2, M1).
        if let Some((grant_id, max_hops)) = hops_blocker {
            return (
                GrantDecision::Deny(DenyReason::MaxHopsExceeded { grant_id, max_hops }),
                Vec::new(),
            );
        }

        // 5. Newly mounted Thing protection for non-pinned grants (C1, H3):
        // Unknown mount time (`None`) is treated fail-safely as newly mounted.
        // `BusAction::Spawn` targets a child adapter namespace prefix rather than a mounted
        // hardware Thing, so an explicit Allow on ExactPath does not downgrade to Ask.
        let is_newly_mounted = match req.thing_mounted_at {
            Some(mounted_at) => mounted_at > winner.created_at,
            None => true,
        };

        let downgraded_to_ask = req.action != BusAction::Spawn
            && winner.effect == GrantEffect::Allow
            && !winner.target.is_thing_pinned()
            && is_newly_mounted
            && (req.schema_safety == SafetyClass::Critical || !winner.follow_new);

        if winner.effect == GrantEffect::Ask || downgraded_to_ask {
            if !guard.policy_active {
                return (GrantDecision::Deny(DenyReason::PolicyUnavailable), Vec::new());
            }
            let reason = if downgraded_to_ask {
                AskReason::NewThingOnProtectedGrant
            } else {
                AskReason::ExplicitAsk
            };
            return (
                GrantDecision::Ask {
                    grant_id: winner.id,
                    reason,
                    constraints: combined_constraints,
                },
                rate_limits,
            );
        }

        (
            GrantDecision::Allow {
                grant_id: winner.id,
                constraints: combined_constraints,
            },
            rate_limits,
        )
    }

    /// Monotonic child delegation: computes `effective(child) = effective(parent) ∩ child_manifest` (H1).
    ///
    /// - Any child grant not covered by a parent `Allow`/`Ask` grant is dropped.
    /// - Child effect matches `parent.evaluate()` on the child target (most-specific covering
    ///   parent grant wins, so a narrower parent `Ask` is NEVER overridden by a broader parent `Allow`).
    /// - Narrower or overlapping parent `Ask` grants propagate / downgrade monotonically.
    /// - Constraints tighten across ALL covering parent grants + child constraints (M1).
    /// - `created_at` is preserved from covering parent grants (never reset to now!).
    /// - All parent `Deny` grants propagate monotonically onto the child with parent links.
    /// - Sandbox capabilities are intersected (`LocalOnly ∩ HostPattern = None`) and validated.
    pub fn delegate_for_child(
        &self,
        parent: &PrincipalId,
        child: &PrincipalId,
        requested_bus_grants: &[Grant],
        requested_sandbox: &[SandboxCapability],
        parent_sandbox: &[SandboxCapability],
        tree: &PathTree,
    ) -> Result<EffectiveChildGrants, CoreError> {
        let now = Utc::now();
        let parent_grants = self.list_for_principal(parent);
        let mut effective_bus = Vec::new();
        let mut parent_links = Vec::new();

        // Always propagate parent Deny grants monotonically onto the child.
        for pg in parent_grants
            .iter()
            .filter(|g| g.effect == GrantEffect::Deny && !g.is_expired(now))
        {
            let mut propagated = pg.clone();
            propagated.id = Uuid::now_v7();
            propagated.principal = child.clone();
            propagated.issued_by = parent.clone();
            propagated.parent_grant_id = Some(pg.id);
            parent_links.push((pg.id, propagated.id));
            effective_bus.push(propagated);
        }

        for cg in requested_bus_grants {
            if cg.effect == GrantEffect::Deny {
                let mut child_deny = cg.clone();
                child_deny.id = Uuid::now_v7();
                child_deny.principal = child.clone();
                child_deny.issued_by = parent.clone();
                child_deny.parent_grant_id = None;
                effective_bus.push(child_deny);
                continue;
            }

            // Find ALL parent Allow/Ask grants that cover this child grant's action, target, and schema.
            let covering: Vec<&Grant> = parent_grants
                .iter()
                .filter(|pg| {
                    pg.effect != GrantEffect::Deny
                        && pg.action == cg.action
                        && !pg.is_expired(now)
                        && cg.target.is_subset_of(&pg.target, tree)
                        && cg.schema.is_subset_of(&pg.schema)
                })
                .collect();

            if covering.is_empty() {
                // Outside parent's effective grant set -> omitted from intersection.
                continue;
            }

            // H1: Match parent's `evaluate()` specificity ordering (Thing > ExactPath > PathGlob,
            // then Schema, then Ask > Allow) — NEVER pick a broad Allow over a narrower Ask!
            let winning_parent = covering
                .iter()
                .copied()
                .max_by(|a, b| compare_grant_specificity(a, b))
                .expect("covering is non-empty");

            // Combine constraints across ALL covering parent grants + child constraints (M1).
            let mut constraints = cg.constraints.clone();
            let mut earliest_created_at = winning_parent.created_at;
            let mut combined_follow_new = cg.follow_new;
            for pg in &covering {
                constraints = constraints.intersect(&pg.constraints);
                if pg.created_at < earliest_created_at {
                    earliest_created_at = pg.created_at;
                }
                combined_follow_new = combined_follow_new && pg.follow_new;
                // H1(c) defense-in-depth: an ExactPath child under an ID-pinned parent
                // must never follow hardware replacements.
                if matches!(cg.target, GrantTarget::ExactPath(_)) && pg.target.is_thing_pinned() {
                    combined_follow_new = false;
                }
            }

            let mut effect = match (winning_parent.effect, cg.effect) {
                (GrantEffect::Ask, _) | (_, GrantEffect::Ask) => GrantEffect::Ask,
                _ => GrantEffect::Allow,
            };

            // Also check parent Ask grants that are narrower than or overlap with this child Allow grant!
            let mut narrower_parent_asks: Vec<&Grant> = Vec::new();
            if effect == GrantEffect::Allow {
                for pg in parent_grants.iter().filter(|pg| {
                    pg.effect == GrantEffect::Ask && pg.action == cg.action && !pg.is_expired(now)
                }) {
                    if pg.target.is_subset_of(&cg.target, tree)
                        && pg.schema.is_subset_of(&cg.schema)
                    {
                        narrower_parent_asks.push(pg);
                    } else if pg.target.may_overlap(&cg.target, tree)
                        && schema_patterns_may_overlap(&pg.schema, &cg.schema)
                    {
                        // Partial overlap with a parent Ask -> conservatively downgrade to Ask.
                        effect = GrantEffect::Ask;
                    }
                }
            }

            let child_grant_id = Uuid::now_v7();
            let mut granted = cg.clone();
            granted.id = child_grant_id;
            granted.principal = child.clone();
            granted.effect = effect;
            granted.constraints = constraints;
            granted.follow_new = combined_follow_new;
            // H1: Preserve parent's created_at (never reset to now!).
            granted.created_at = earliest_created_at;
            granted.issued_by = parent.clone();
            granted.parent_grant_id = Some(winning_parent.id);

            for pg in &covering {
                parent_links.push((pg.id, child_grant_id));
            }
            effective_bus.push(granted);

            // Propagate narrower parent Ask grants within child's granted scope.
            for pg in narrower_parent_asks {
                let mut propagated_ask = pg.clone();
                propagated_ask.id = Uuid::now_v7();
                propagated_ask.principal = child.clone();
                propagated_ask.issued_by = parent.clone();
                propagated_ask.parent_grant_id = Some(pg.id);
                parent_links.push((pg.id, propagated_ask.id));
                effective_bus.push(propagated_ask);
            }
        }

        let effective_sandbox =
            intersect_sandbox_capabilities(parent_sandbox, requested_sandbox)?;

        Ok(EffectiveChildGrants {
            bus_grants: effective_bus,
            sandbox: effective_sandbox,
            parent_links,
        })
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

fn compare_grant_specificity(a: &Grant, b: &Grant) -> std::cmp::Ordering {
    a.target
        .specificity()
        .cmp(&b.target.specificity())
        .then_with(|| a.schema.specificity().cmp(&b.schema.specificity()))
        .then_with(|| effect_rank(a.effect).cmp(&effect_rank(b.effect)))
}
