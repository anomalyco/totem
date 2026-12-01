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
//! 4. **Newly mounted Thing protection:** when a non-`ThingId`-pinned `Allow` matches
//!    a newly mounted Thing (`mounted_at > grant.created_at`) on a
//!    [`SafetyClass::Critical`] schema (or whenever `!grant.follow_new`), the grant
//!    downgrades to `Ask` (or `Deny` if the policy adapter is inactive).
//! 5. **Default `Deny`:** if no grant matches, access is denied.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::sync::watch;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{CoreError, ManifestError};
use crate::event::Provenance;
use crate::path::{monotonic_utc_now, Path, PathGlob, PathTree, ThingId};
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

/// Bus-level actions governed by `Grant`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BusAction {
    /// Emit fact/response events.
    Emit,
    /// Receive events via a route or stream.
    Receive,
    /// Submit correlated request events.
    Request,
    /// Spawn child adapters with a monotonic subset of parent grants.
    Spawn,
    /// Alias or move a ThingId onto a destination Path (checked on both source and destination).
    Mount,
}

/// Network egress capability declared in an adapter manifest (Invariant 7).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum EgressRule {
    /// No network access permitted.
    None,
    /// Local network / loopback CIDRs only (no public internet egress).
    LocalOnly { cidrs: Vec<String> },
    /// Internet egress restricted to explicit host/domain patterns.
    HostPattern { hosts: Vec<String> },
}

impl EgressRule {
    /// Returns `true` if this egress rule permits internet egress outside local CIDRs.
    pub fn allows_internet(&self) -> bool {
        matches!(self, Self::HostPattern { hosts } if !hosts.is_empty())
    }

    /// Conservative intersection of a child egress request against a parent egress rule.
    pub fn intersect(&self, parent: &EgressRule) -> Option<EgressRule> {
        match (self, parent) {
            (Self::None, _) | (_, Self::None) => Some(Self::None),
            (Self::LocalOnly { cidrs: c }, Self::LocalOnly { cidrs: p }) => {
                let allowed: Vec<String> = c.iter().filter(|x| p.contains(x)).cloned().collect();
                if allowed.is_empty() {
                    Some(Self::None)
                } else {
                    Some(Self::LocalOnly { cidrs: allowed })
                }
            }
            (Self::LocalOnly { cidrs }, Self::HostPattern { .. }) => {
                Some(Self::LocalOnly { cidrs: cidrs.clone() })
            }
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

/// Enforces the **Exfiltration Triangle invariant**: an adapter declaring
/// [`SecretMode::DirectLocalOnly`] CANNOT combine with internet [`EgressRule::HostPattern`].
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

    if direct_secrets.is_empty() {
        return Ok(());
    }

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

    /// Conservative subset check used in monotonic child delegation.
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
    /// Returns the stricter of two rate limits for monotonic child delegation.
    pub fn tighten(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (None, x) | (x, None) => x,
            (Some(x), Some(y)) => {
                // Compare effective rate (events per ms) conservatively and take the stricter window/cooldown.
                let x_rate = (x.max_events as f64) / (x.window_ms.max(1) as f64);
                let y_rate = (y.max_events as f64) / (y.window_ms.max(1) as f64);
                let (max_events, window_ms) = if x_rate <= y_rate {
                    (x.max_events, x.window_ms)
                } else {
                    (y.max_events, y.window_ms)
                };
                let cooldown_ms = match (x.cooldown_ms, y.cooldown_ms) {
                    (Some(cx), Some(cy)) => Some(cx.max(cy)),
                    (Some(c), None) | (None, Some(c)) => Some(c),
                    (None, None) => None,
                };
                Some(Self {
                    max_events,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Grant {
    pub id: Uuid,
    pub principal: PrincipalId,
    pub action: BusAction,
    pub target: GrantTarget,
    pub schema: SchemaPattern,
    pub effect: GrantEffect,
    #[serde(default)]
    pub constraints: GrantConstraints,
    /// Creation timestamp used to detect newly mounted Things under path-glob grants.
    pub created_at: DateTime<Utc>,
    /// If `false`, a non-`ThingId`-pinned grant does NOT auto-allow Things mounted
    /// after `created_at` (even for `SafetyClass::Standard` schemas).
    /// For `SafetyClass::Critical` schemas, newly mounted Things ALWAYS downgrade to `Ask`
    /// under path-glob grants regardless of `follow_new`.
    #[serde(default = "default_follow_new")]
    pub follow_new: bool,
    pub issued_by: PrincipalId,
}

fn default_follow_new() -> bool {
    true
}

impl Grant {
    /// Creates a new Grant stamped with the current monotonic UTC timestamp.
    pub fn new(
        principal: PrincipalId,
        action: BusAction,
        target: GrantTarget,
        schema: SchemaPattern,
        effect: GrantEffect,
        issued_by: PrincipalId,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            principal,
            action,
            target,
            schema,
            effect,
            constraints: GrantConstraints::default(),
            created_at: monotonic_utc_now(),
            follow_new: true,
            issued_by,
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

/// Short-lived capability token bound to `(principal, grant_epoch, expires_at)` (Invariant 10).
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
    /// Base64url-encoded HMAC-SHA256 tag verified against the bus's ephemeral in-memory key.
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
}

struct GrantTableState {
    grants: Vec<Grant>,
    policy_active: bool,
    policy_principals: Vec<PrincipalId>,
    principal_epochs: HashMap<PrincipalId, watch::Sender<GrantEpoch>>,
}

/// Fail-closed in-memory Grant enforcement table.
///
/// # Evaluation Algebra
///
/// 1. **Hard invariants:** `ephemeral` schemas delivered to `Storage` or `Agent`
///    subscribers ALWAYS evaluate to `Deny`.
/// 2. **Monotone `Deny` wins:** any matching `Deny` grant overrides EVERY `Allow`
///    or `Ask` grant, regardless of target specificity. Narrower `Allow` carve-outs
///    under a broader `Deny` are intentionally impossible.
/// 3. **Most-specific `Allow`/`Ask` wins:** `GrantTarget::Thing` outranks
///    `GrantTarget::ExactPath`, which outranks `GrantTarget::PathGlob` (longest literal
///    prefix), then `SchemaPattern` specificity, then `Ask` over `Allow`.
/// 4. **Newly mounted Thing downgrade:** if the winning `Allow` is not pinned to a
///    `ThingId` and `thing_mounted_at > grant.created_at` on a `SafetyClass::Critical`
///    schema (or when `!grant.follow_new`), the decision downgrades to `Ask`
///    (or `Deny(PolicyUnavailable)` if the policy adapter is inactive).
/// 5. **Default `Deny`:** unmatched actions are always denied.
pub struct GrantTable {
    state: RwLock<GrantTableState>,
    global_epoch: AtomicU64,
    /// Ephemeral per-process HMAC key (never persisted to disk).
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
    /// Creates an empty fail-closed `GrantTable` with a fresh ephemeral HMAC key.
    pub fn new() -> Self {
        let u1 = Uuid::now_v7();
        let u2 = Uuid::now_v7();
        let mut token_secret = [0u8; 32];
        token_secret[..16].copy_from_slice(u1.as_bytes());
        token_secret[16..].copy_from_slice(u2.as_bytes());

        Self {
            state: RwLock::new(GrantTableState {
                grants: Vec::new(),
                policy_active: true,
                policy_principals: Vec::new(),
                principal_epochs: HashMap::new(),
            }),
            global_epoch: AtomicU64::new(1),
            token_secret,
        }
    }

    /// Marks whether a policy adapter / approval handler is currently active.
    ///
    /// When set to `false` (policy adapter crashed or removed), the core keeps
    /// enforcing the last compiled grants and fails closed on `Ask` and unknowns.
    pub fn set_policy_active(&self, active: bool) {
        self.state.write().policy_active = active;
    }

    /// Returns whether the policy adapter is currently active.
    pub fn is_policy_active(&self) -> bool {
        self.state.read().policy_active
    }

    /// Registers a principal as a policy adapter so self-elevation checks apply to it.
    pub fn register_policy_principal(&self, principal: PrincipalId) {
        let mut guard = self.state.write();
        if !guard.policy_principals.contains(&principal) {
            guard.policy_principals.push(principal);
        }
        guard.policy_active = true;
    }

    /// Adds a grant to the table, enforcing policy-adapter self-elevation prevention.
    ///
    /// A policy adapter can NEVER grant or widen permissions for itself or for root;
    /// only `PrincipalId::root()` can modify a policy adapter's grants.
    pub fn add_grant(&self, grant: Grant) -> Result<Uuid, CoreError> {
        let mut guard = self.state.write();
        if !grant.issued_by.is_root() {
            if grant.principal == grant.issued_by
                && guard.policy_principals.contains(&grant.issued_by)
            {
                return Err(CoreError::PolicySelfElevation(format!(
                    "policy adapter '{}' cannot modify its own grants",
                    grant.issued_by
                )));
            }
            if grant.principal.is_root() {
                return Err(CoreError::PolicySelfElevation(format!(
                    "principal '{}' cannot modify root grants",
                    grant.issued_by
                )));
            }
            if guard.policy_principals.contains(&grant.principal) {
                return Err(CoreError::PolicySelfElevation(format!(
                    "only root may modify grants for policy adapter '{}'",
                    grant.principal
                )));
            }
        }
        let id = grant.id;
        let principal = grant.principal.clone();
        guard.grants.push(grant);
        // Adding a Deny or modifying grants advances the principal's epoch if already tracked.
        guard
            .principal_epochs
            .entry(principal)
            .or_insert_with(|| watch::channel(GrantEpoch(1)).0);
        Ok(id)
    }

    /// Revokes a single grant by `grant_id`, advancing the affected principal's `GrantEpoch`
    /// and immediately notifying active stream watchers.
    pub fn revoke_grant(&self, grant_id: Uuid, actor: &PrincipalId) -> Result<GrantEpoch, CoreError> {
        let mut guard = self.state.write();
        let pos = guard
            .grants
            .iter()
            .position(|g| g.id == grant_id)
            .ok_or_else(|| CoreError::Denied(format!("grant '{grant_id}' not found")))?;

        let target_principal = guard.grants[pos].principal.clone();
        if !actor.is_root()
            && (target_principal.is_root() || guard.policy_principals.contains(&target_principal))
        {
            return Err(CoreError::PolicySelfElevation(format!(
                "principal '{actor}' cannot revoke grants for '{target_principal}'"
            )));
        }

        guard.grants.remove(pos);
        Ok(self.bump_epoch_locked(&mut guard, &target_principal))
    }

    /// Revokes all grants for `principal`, advancing their `GrantEpoch` immediately.
    pub fn revoke_all_for_principal(
        &self,
        principal: &PrincipalId,
        actor: &PrincipalId,
    ) -> Result<GrantEpoch, CoreError> {
        let mut guard = self.state.write();
        if !actor.is_root()
            && (principal.is_root() || guard.policy_principals.contains(principal))
        {
            return Err(CoreError::PolicySelfElevation(format!(
                "principal '{actor}' cannot revoke grants for '{principal}'"
            )));
        }
        guard.grants.retain(|g| &g.principal != principal);
        Ok(self.bump_epoch_locked(&mut guard, principal))
    }

    /// Adds an explicit `Deny` grant and advances the principal's `GrantEpoch` so live
    /// streams and tokens bound to the old epoch are immediately terminated.
    pub fn add_revoking_deny(&self, deny_grant: Grant) -> Result<GrantEpoch, CoreError> {
        let principal = deny_grant.principal.clone();
        self.add_grant(deny_grant)?;
        let mut guard = self.state.write();
        Ok(self.bump_epoch_locked(&mut guard, &principal))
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
            .cloned()
            .collect()
    }

    /// Deterministic fail-closed evaluation of a bus action against the compiled grant table.
    pub fn evaluate(&self, req: &GrantCheck<'_>) -> GrantDecision {
        // 1. Hard invariant (Invariant 11): ephemeral schemas can NEVER reach Storage or Agent.
        if req.action == BusAction::Receive
            && req.schema_ephemeral
            && matches!(
                req.subscriber_class,
                SubscriberClass::Storage | SubscriberClass::Agent
            )
        {
            return GrantDecision::Deny(DenyReason::EphemeralRestricted);
        }

        let guard = self.state.read();

        let matching: Vec<&Grant> = guard
            .grants
            .iter()
            .filter(|g| {
                &g.principal == req.principal
                    && g.action == req.action
                    && !g.is_expired(req.now)
                    && g.target.matches(req.thing_id, req.path)
                    && g.schema.matches(req.schema)
            })
            .collect();

        if matching.is_empty() {
            return GrantDecision::Deny(DenyReason::NoMatchingGrant);
        }

        // 2. Monotone Deny wins: cannot be carved out by a narrower Allow.
        if let Some(deny) = matching.iter().find(|g| g.effect == GrantEffect::Deny) {
            return GrantDecision::Deny(DenyReason::ExplicitDeny { grant_id: deny.id });
        }

        // 3. Most-specific Allow/Ask wins (Thing > ExactPath > PathGlob, then Schema, then Ask > Allow).
        let winner = matching
            .into_iter()
            .max_by(|a, b| {
                a.target
                    .specificity()
                    .cmp(&b.target.specificity())
                    .then_with(|| a.schema.specificity().cmp(&b.schema.specificity()))
                    .then_with(|| {
                        let rank = |e: GrantEffect| match e {
                            GrantEffect::Allow => 0u8,
                            GrantEffect::Ask => 1u8,
                            GrantEffect::Deny => 2u8,
                        };
                        rank(a.effect).cmp(&rank(b.effect))
                    })
            })
            .expect("matching is non-empty");

        // Constraint check: deny_tainted_llm (Invariant 9).
        if winner.constraints.deny_tainted_llm && req.provenance.is_tainted_llm() {
            return GrantDecision::Deny(DenyReason::TaintedLlmBlocked {
                grant_id: winner.id,
            });
        }

        // Constraint check: max_hops (Invariant 2).
        if let Some(max_hops) = winner.constraints.max_hops {
            if req.hop_count > max_hops {
                return GrantDecision::Deny(DenyReason::MaxHopsExceeded {
                    grant_id: winner.id,
                    max_hops,
                });
            }
        }

        // 4. Newly mounted Thing protection for non-pinned grants:
        // If a PathGlob (or non-ThingId) Allow matches a newly mounted Thing
        // (mounted_at > grant.created_at) on a Critical schema or when !follow_new,
        // downgrade to Ask (or fail-closed Deny if policy adapter is inactive).
        let is_newly_mounted = req
            .thing_mounted_at
            .is_some_and(|mounted_at| mounted_at > winner.created_at);

        let downgraded_to_ask = winner.effect == GrantEffect::Allow
            && !winner.target.is_thing_pinned()
            && is_newly_mounted
            && (req.schema_safety == SafetyClass::Critical || !winner.follow_new);

        if winner.effect == GrantEffect::Ask || downgraded_to_ask {
            if !guard.policy_active {
                return GrantDecision::Deny(DenyReason::PolicyUnavailable);
            }
            let reason = if downgraded_to_ask {
                AskReason::NewThingOnProtectedGrant
            } else {
                AskReason::ExplicitAsk
            };
            return GrantDecision::Ask {
                grant_id: winner.id,
                reason,
                constraints: winner.constraints.clone(),
            };
        }

        GrantDecision::Allow {
            grant_id: winner.id,
            constraints: winner.constraints.clone(),
        }
    }

    /// Monotonic child delegation: computes `effective(child) = effective(parent) ∩ child_manifest`.
    ///
    /// - Any child grant not covered by a parent `Allow`/`Ask` grant is dropped.
    /// - `Allow ∩ Ask = Ask` (tightens toward requiring approval).
    /// - Constraints tighten to the stricter bound of parent and child.
    /// - All parent `Deny` grants propagate monotonically onto the child.
    /// - Sandbox capabilities are intersected and re-validated against the Exfiltration Triangle.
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

        // Always propagate parent Deny grants monotonically onto the child.
        for pg in parent_grants
            .iter()
            .filter(|g| g.effect == GrantEffect::Deny && !g.is_expired(now))
        {
            let mut propagated = pg.clone();
            propagated.id = Uuid::now_v7();
            propagated.principal = child.clone();
            propagated.issued_by = parent.clone();
            effective_bus.push(propagated);
        }

        for cg in requested_bus_grants {
            if cg.effect == GrantEffect::Deny {
                let mut child_deny = cg.clone();
                child_deny.principal = child.clone();
                child_deny.issued_by = parent.clone();
                effective_bus.push(child_deny);
                continue;
            }

            // Find all parent Allow/Ask grants that cover this child grant's action, target, and schema.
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

            // Pick the best covering parent grant (prefer Allow over Ask if parent explicitly has Allow).
            let best_parent = covering
                .into_iter()
                .min_by_key(|pg| match pg.effect {
                    GrantEffect::Allow => 0u8,
                    GrantEffect::Ask => 1u8,
                    GrantEffect::Deny => 2u8,
                })
                .expect("covering is non-empty");

            let effect = match (best_parent.effect, cg.effect) {
                (GrantEffect::Ask, _) | (_, GrantEffect::Ask) => GrantEffect::Ask,
                _ => GrantEffect::Allow,
            };

            let constraints = best_parent.constraints.intersect(&cg.constraints);
            let follow_new = best_parent.follow_new && cg.follow_new;

            let mut granted = cg.clone();
            granted.id = Uuid::now_v7();
            granted.principal = child.clone();
            granted.effect = effect;
            granted.constraints = constraints;
            granted.follow_new = follow_new;
            granted.created_at = monotonic_utc_now();
            granted.issued_by = parent.clone();
            effective_bus.push(granted);
        }

        let effective_sandbox =
            intersect_sandbox_capabilities(parent_sandbox, requested_sandbox)?;

        Ok(EffectiveChildGrants {
            bus_grants: effective_bus,
            sandbox: effective_sandbox,
        })
    }

    /// Mints a short-lived `StreamCapabilityToken` bound to `(principal, current_epoch, expires_at)`.
    pub fn mint_stream_token(
        &self,
        principal: &PrincipalId,
        target: GrantTarget,
        schema: SchemaPattern,
        ttl_secs: u64,
    ) -> Result<StreamCapabilityToken, CoreError> {
        // Require the principal to hold at least one active Allow grant (or root) for Receive/Emit/Request.
        let active = self.list_for_principal(principal);
        if !principal.is_root() && active.iter().all(|g| g.effect == GrantEffect::Deny) {
            return Err(CoreError::Denied(format!(
                "principal '{principal}' has no active grants to mint a capability token"
            )));
        }

        let grant_epoch = self.current_epoch(principal);
        let expires_at = Utc::now() + Duration::seconds(ttl_secs.max(1) as i64);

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

    /// Verifies a `StreamCapabilityToken`'s HMAC signature, TTL, and live `GrantEpoch`.
    pub fn verify_stream_token(&self, token: &StreamCapabilityToken) -> Result<(), CoreError> {
        let expected = self.sign_token(token);
        if token.signature != expected {
            return Err(CoreError::InvalidToken("invalid signature".to_string()));
        }
        if Utc::now() >= token.expires_at {
            return Err(CoreError::InvalidToken("token expired".to_string()));
        }
        let current = self.current_epoch(&token.principal);
        if token.grant_epoch != current {
            return Err(CoreError::InvalidToken(format!(
                "grant epoch mismatch: token epoch {} != current epoch {}",
                token.grant_epoch, current
            )));
        }
        Ok(())
    }

    fn sign_token(&self, token: &StreamCapabilityToken) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.token_secret).expect("HMAC accepts any key length");
        mac.update(&token.signing_payload());
        let tag = mac.finalize().into_bytes();
        URL_SAFE_NO_PAD.encode(tag)
    }
}
